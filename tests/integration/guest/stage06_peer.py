# stage06_peer.py|tests/integration/guest/stage06_peer.py|rev 0.1.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Run one real peer in each isolated QEMU guest's routed peer namespace."""

import ipaddress
import json
import re
import subprocess

from mesh import TUNNEL, _MOUNT_CLIENT_STATE, guest_ip
from stage01 import CLIENT_STATE, LabError, checked_command, local_status
from stage04_signal import put, stop_unit
from stage05_management import retry, unit


NAMESPACE = "stage06-peer"
HOSTLINK = "st06edgehost"
PEERLINK = "st06edgepeer"
SERVICE = "netbird-stage06-peer"
NETWORKS = {"left": ipaddress.IPv4Network("198.18.6.0/24"), "right": ipaddress.IPv4Network("198.18.7.0/24")}
OVERLAY = ipaddress.IPv4Network("100.64.0.0/10")


def prepare(cfg, role):
    network = NETWORKS[role]
    other = NETWORKS["right" if role == "left" else "left"]
    remote = cfg["right" if role == "left" else "left"]
    forwarding = checked_command(["sysctl", "-n", "net.ipv4.ip_forward"], "read guest forwarding").strip()
    put(cfg["work"] / "forwarding", forwarding.decode())
    checked_command(["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"], "enable routed QEMU peer segments")
    guest_ip("netns", "add", NAMESPACE)
    guest_ip("link", "add", HOSTLINK, "type", "veth", "peer", "name", PEERLINK)
    guest_ip("link", "set", PEERLINK, "netns", NAMESPACE)
    guest_ip("address", "add", f"{network[1]}/{network.prefixlen}", "dev", HOSTLINK)
    guest_ip("link", "set", HOSTLINK, "up")
    guest_ip("-n", NAMESPACE, "link", "set", "lo", "up")
    guest_ip("-n", NAMESPACE, "address", "add", f"{network[2]}/{network.prefixlen}", "dev", PEERLINK)
    guest_ip("-n", NAMESPACE, "link", "set", PEERLINK, "up")
    guest_ip("-n", NAMESPACE, "route", "add", "default", "via", str(network[1]))
    guest_ip("route", "add", str(other), "via", remote)


def options(cfg):
    peer_dir = cfg["work"] / "peer"
    return [
        "ip", "netns", "exec", NAMESPACE, "unshare", "--mount", "--propagation", "private",
        "/bin/sh", "-ec", _MOUNT_CLIENT_STATE, "nb-edge-fixture", str(peer_dir / "state"),
        str(cfg["client"]), "--daemon-addr", f"unix://{peer_dir / 'peer.sock'}", "--log-file", "console",
    ]


def bring_up(cfg, role, setup_key=None, force_relay=False):
    if CLIENT_STATE.is_symlink():
        raise LabError("peer state mount target is invalid")
    CLIENT_STATE.mkdir(mode=0o700, exist_ok=True)
    peer_dir = cfg["work"] / "peer"
    peer_dir.mkdir(mode=0o700, exist_ok=True)
    (peer_dir / "state").mkdir(mode=0o700, exist_ok=True)
    cli = options(cfg)
    if setup_key is not None:
        if not re.fullmatch(r"[A-Za-z0-9-]{12,128}", setup_key):
            raise LabError("invalid disposable peer enrollment key")
        unit(SERVICE, [*cli, "service", "run", "--config", str(peer_dir / "config.json")])
        retry(lambda: bool(local_status(cli).get("daemonStatus")), "peer daemon readiness expired", seconds=24)
    args = [
        *cli, "up", "--management-url", cfg["origin"], "--hostname", f"stage06-{role}",
        "--interface-name", TUNNEL, "--disable-dns", "--disable-client-routes", "--disable-server-routes",
    ]
    if force_relay:
        args.append("--force-relay")
    path = None
    if setup_key is not None:
        path = put(peer_dir / "setup-key", setup_key)
        args.extend(["--setup-key-file", str(path)])
    try:
        result = subprocess.run(args, capture_output=True, timeout=45, check=False)
        if result.returncode:
            diagnostic = (result.stdout + result.stderr).decode(errors="replace").casefold()
            stages = (
                ("unknown flag", "unsupported_flag"), ("refused the settings update", "invalid_settings"),
                ("certificate", "tls_certificate"), ("no such host", "dns"),
                ("deadline exceeded", "deadline"), ("connection refused", "connection_refused"),
                ("decrypt", "management_envelope"), ("invalid setup", "setup_key"),
                ("setup key", "setup_key"), ("login failed", "login"),
                ("wireguard", "wireguard"), ("firewall", "firewall"),
            )
            symptom = next((label for marker, label in stages if marker in diagnostic), "unclassified")
            rpc = re.search(r"\bcode = (unauthenticated|permissiondenied|invalidargument|unavailable|internal|unknown|failedprecondition|deadlineexceeded)\b",
                            diagnostic)
            suffix = f", grpc={rpc[1]}" if rpc else ""
            raise LabError(f"enroll or reconnect {role} real peer failed (exit {result.returncode}, {symptom}{suffix})")
    finally:
        if path is not None:
            path.unlink()


def peer_state(cfg):
    raw = local_status(options(cfg))
    try:
        address = ipaddress.ip_interface(raw.get("netbirdIp") or "").ip
    except (TypeError, ValueError):
        address = None
    entries = []
    for value in (raw.get("peers") or {}).get("details") or []:
        if not isinstance(value, dict):
            continue
        try:
            ip = ipaddress.ip_interface(value.get("netbirdIp") or "").ip
        except (TypeError, ValueError):
            continue
        if ip in OVERLAY:
            entries.append({"address": str(ip), "transport": value.get("connectionType"),
                            "connected": (value.get("status") or "").casefold() == "connected"})
    return {
        "address": str(address) if address is not None and address in OVERLAY else None,
        "management": (raw.get("management") or {}).get("connected", False),
        "signal": (raw.get("signal") or {}).get("connected", False),
        "peers": entries,
    }


def ready_state(cfg, seconds=45):
    def connected():
        result = peer_state(cfg)
        return result if result["management"] and result["signal"] and result["address"] else None
    return retry(connected, "real peer did not establish both Management and Signal streams", seconds=seconds)


def relay_only(cfg, role):
    other = NETWORKS["right" if role == "left" else "left"]
    guest_ip("-n", NAMESPACE, "route", "replace", "blackhole", str(other))
    return reconnect(cfg, role, force_relay=True)


def reconnect(cfg, role, force_relay):
    checked_command([*options(cfg), "down"], "disconnect the fixture peer before reconnecting", timeout=14)
    bring_up(cfg, role, force_relay=force_relay)
    return ready_state(cfg)


def test_path(cfg, destination, transport):
    if transport not in ("P2P", "Relayed"):
        raise LabError("invalid expected peer transport")
    try:
        address = ipaddress.ip_address(destination)
    except ValueError as err:
        raise LabError("invalid address in the peer assertion") from err
    if address not in OVERLAY:
        raise LabError("peer assertion requires an enrolled overlay address")
    state = peer_state(cfg)
    chosen = next((p for p in state["peers"] if p["address"] == destination), None)
    if not chosen:
        return False
    route = json.loads(guest_ip("-n", NAMESPACE, "-json", "route", "get", destination))
    if not route or route[0].get("dev") != TUNNEL:
        return False
    if subprocess.run(
        ["ip", "netns", "exec", NAMESPACE, "ping", "-n", "-c", "1", "-W", "2", destination],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4,
        check=False,
    ).returncode != 0:
        return False
    return any(p["address"] == destination and p["connected"] and p["transport"] == transport
               for p in peer_state(cfg)["peers"])


def cleanup(cfg, role):
    stop_unit(SERVICE)
    other = NETWORKS["right" if role == "left" else "left"]
    for command in (
        ["ip", "netns", "delete", NAMESPACE],
        ["ip", "link", "delete", HOSTLINK],
        ["ip", "route", "delete", str(other)],
    ):
        subprocess.run(command, capture_output=True, timeout=8, check=False)
    prior = cfg["work"] / "forwarding"
    if prior.is_file():
        checked_command(["sysctl", "-q", "-w", f"net.ipv4.ip_forward={prior.read_text()}"],
                        "restore guest forwarding", timeout=6)
