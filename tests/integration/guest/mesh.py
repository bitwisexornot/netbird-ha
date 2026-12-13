# tests/integration/guest/mesh.py | rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

import contextlib
import ipaddress
import json
import secrets

from stage01 import (
    CLIENT_STATE,
    LabError,
    checked_command,
    create_setup_key,
    emit,
    local_status,
    ready,
    running,
    store_private,
)


GUEST_BRIDGE = "192.0.2.1"
TUNNEL = "nbparity"
_MOUNT_CLIENT_STATE = 'mount --bind "$1" /var/lib/netbird; shift; exec "$@"'


def guest_ip(*arguments):
    return checked_command(["ip", *arguments], "guest network configuration")


@contextlib.contextmanager
def peer_network():
    prefix = "nb" + secrets.token_hex(4)
    bridge = prefix + "br"
    namespaces = (prefix + "a", prefix + "b")
    with contextlib.ExitStack() as stack:
        if CLIENT_STATE.is_symlink():
            raise LabError("guest client state path is a symbolic link")
        if not CLIENT_STATE.exists():
            CLIENT_STATE.mkdir(mode=0o700)
            stack.callback(CLIENT_STATE.rmdir)
        guest_ip("link", "add", bridge, "type", "bridge")
        stack.callback(guest_ip, "link", "del", bridge)
        guest_ip("address", "add", f"{GUEST_BRIDGE}/24", "dev", bridge)
        guest_ip("link", "set", bridge, "up")
        for number, name in enumerate(namespaces, start=2):
            outside, inside = prefix + f"o{number}", prefix + f"i{number}"
            guest_ip("netns", "add", name)
            stack.callback(guest_ip, "netns", "del", name)
            guest_ip("link", "add", outside, "type", "veth", "peer", "name", inside)
            stack.callback(guest_ip, "link", "del", outside)
            guest_ip("link", "set", inside, "netns", name)
            guest_ip("-n", name, "link", "set", inside, "name", "eth0")
            guest_ip("-n", name, "address", "add", f"192.0.2.{number}/24", "dev", "eth0")
            guest_ip("-n", name, "link", "set", "eth0", "up")
            guest_ip("-n", name, "link", "set", "lo", "up")
            guest_ip("link", "set", outside, "master", bridge)
            guest_ip("link", "set", outside, "up")
        yield namespaces


@contextlib.contextmanager
def start_peer(work, namespace, binary, http, token, hostname, force_relay, enforce_firewall=False):
    work.mkdir(mode=0o700)
    state = work / "state"
    state.mkdir(mode=0o700)
    key = work / "setup-key"
    store_private(key, create_setup_key(http, token, hostname))
    options = [
        "ip", "netns", "exec", namespace, "unshare", "--mount", "--propagation", "private",
        "/bin/sh", "-ec", _MOUNT_CLIENT_STATE, "nb-guest", str(state), binary,
        "--daemon-addr", f"unix://{work / 'peer.sock'}", "--log-file", "console",
    ]
    log = work / "client.log"
    with running([*options, "service", "run", "--config", str(work / "config.json")], log) as daemon:
        ready("peer daemon", 15, lambda: local_status(options).get("daemonStatus"), daemon, log)
        up = [
            *options, "up", "--management-url", http.base, "--setup-key-file", str(key),
            "--hostname", hostname, "--interface-name", TUNNEL, "--disable-dns",
            "--disable-client-routes", "--disable-server-routes",
        ]
        if not enforce_firewall:
            up.append("--disable-firewall")
        if force_relay:
            up.append("--force-relay")
        try:
            checked_command(up, "peer WireGuard enrollment", timeout=40)
        finally:
            key.unlink()
        try:
            yield options, daemon, log
        finally:
            checked_command([*options, "down"], "peer teardown", timeout=12)


def overlay_address(options):
    status = local_status(options)
    if (status.get("management", {}).get("connected") and status.get("signal", {}).get("connected")
            and status.get("netbirdIp")):
        return str(ipaddress.ip_interface(status["netbirdIp"]).ip)
    return None


def path_to(options, destination, transport):
    details = local_status(options).get("peers", {}).get("details", [])
    return any(peer.get("netbirdIp", "").partition("/")[0] == destination
               and peer.get("connectionType") == transport for peer in details)


def ping_peer(namespace, options, destination, peer, transport):
    _, daemon, log = peer

    def ping_and_check_path():
        route = json.loads(guest_ip("-n", namespace, "-json", "route", "get", destination))
        if not route or route[0].get("dev") != TUNNEL:
            return False
        checked_command(["ip", "netns", "exec", namespace, "ping", "-n", "-c", "1", "-W", "2", destination],
                        "WireGuard ping", timeout=4)
        return path_to(options, destination, transport)

    ready(f"successful encrypted ICMP on {transport}", 40, ping_and_check_path, daemon, log)


def round_trip(work, namespaces, binaries, http, token, transport):
    variant = transport.lower()
    force_relay = transport == "Relayed"
    with contextlib.ExitStack() as stack:
        peers = []
        for index, (namespace, binary) in enumerate(zip(namespaces, binaries, strict=True)):
            name = f"stage02-{variant}-{index}"
            peer = stack.enter_context(start_peer(work / name, namespace, binary, http, token, name, force_relay))
            peers.append(peer)
        addresses = [ready("Signal and Management sync", 30, lambda: overlay_address(options), daemon, log)
                     for options, daemon, log in peers]
        if len(set(addresses)) != len(addresses):
            raise LabError("management did not allocate distinct peer addresses")
        for index, (namespace, peer) in enumerate(zip(namespaces, peers, strict=True)):
            ping_peer(namespace, peer[0], addresses[1 - index], peer, transport)
        emit(f"wireguard_{variant}_bidirectional", "PASS", transport=transport, peers=2)
