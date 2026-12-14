# run.py|tests/integration/qemu/run.py|rev 0.1.0

"""Boot verified local QEMU guests and run a staged, file-configured lab."""

import argparse
from dataclasses import dataclass
from errno import EADDRINUSE
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import subprocess
import tarfile
import tempfile
import time


GUEST_USER = "netbirdlab"
GUEST_HOME = f"/home/{GUEST_USER}"
GUEST_WORK = f"{GUEST_HOME}/stage01"
MARKER = "/run/netbird-ha-qemu-stage01"
MAX_LOG_BYTES = 1024 * 1024


@dataclass(frozen=True)
class GuestImage:
    path: Path
    digest: str
    disk_size: int

    def evidence(self):
        return {"name": self.path.name, "sha256": self.digest}


def integer(value, label, lower, upper):
    if type(value) is not int or not lower <= value <= upper:
        raise ValueError(f"{label} must be an integer in {lower}..{upper}")
    return value


def fields(value, required, optional, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    missing = required - value.keys()
    unknown = value.keys() - required - optional
    if missing or unknown:
        raise ValueError(f"{label} missing {sorted(missing)}, unknown {sorted(unknown)}")


def load_topology(path):
    with path.open(encoding="utf-8") as handle:
        topology = json.load(handle)
    fields(topology, {"nodes", "actions"},
           {"peer_link_port", "peer_link_ssh", "peer_link_ssh_fixture", "boot_timeout_seconds"}, "topology")
    topology["boot_timeout_seconds"] = integer(
        topology.get("boot_timeout_seconds", 240), "boot_timeout_seconds", 15, 1800
    )
    nodes = topology["nodes"]
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= 2:
        raise ValueError("topology requires one or two nodes")
    names = set()
    ports = set()
    addresses = []
    for node in nodes:
        fields(node, {"name", "role", "ssh_port"}, {"memory_mib", "vcpus", "link_address"}, "node")
        for key in ("name", "role"):
            if not isinstance(node[key], str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", node[key]):
                raise ValueError(f"node {key} must be a lowercase DNS-style identifier")
        integer(node["ssh_port"], "ssh_port", 1024, 65535)
        if node["name"] in names or node["ssh_port"] in ports:
            raise ValueError("node names and SSH ports must be unique")
        names.add(node["name"])
        ports.add(node["ssh_port"])
        node["memory_mib"] = integer(node.get("memory_mib", 1536), "memory_mib", 768, 32768)
        node["vcpus"] = integer(node.get("vcpus", 2), "vcpus", 1, 8)
        if len(nodes) == 2:
            address = ipaddress.IPv4Interface(node.get("link_address", ""))
            private_ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            if not any(address.network.subnet_of(ipaddress.IPv4Network(net)) for net in private_ranges):
                raise ValueError("link_address requires a private RFC 1918 IPv4 subnet")
            if address.ip in (address.network.network_address, address.network.broadcast_address):
                raise ValueError("link_address cannot be the network or broadcast address")
            node["link_address"] = str(address)
            addresses.append(address)
        elif "link_address" in node:
            raise ValueError("the private link requires two nodes")
    if len(nodes) == 2:
        peer_port = integer(topology.get("peer_link_port"), "peer_link_port", 1024, 65535)
        if peer_port in ports or addresses[0].network != addresses[1].network or addresses[0] == addresses[1]:
            raise ValueError("use distinct ports and two distinct addresses on one private subnet")
        ports.add(peer_port)
    elif "peer_link_port" in topology:
        raise ValueError("peer_link_port requires two nodes")
    if "peer_link_ssh" in topology and (
        type(topology["peer_link_ssh"]) is not bool or len(nodes) != 2
    ):
        raise ValueError("peer_link_ssh must be a boolean and requires two nodes")
    if "peer_link_ssh_fixture" in topology and (
        not topology.get("peer_link_ssh") or topology["peer_link_ssh_fixture"] not in ("signal", "management", "edge", "soak")
    ):
        raise ValueError("peer_link_ssh_fixture requires peer_link_ssh and a known native fixture")
    actions = topology["actions"]
    if not isinstance(actions, list) or not actions:
        raise ValueError("topology requires at least one action")
    for action in actions:
        fields(action, {"node", "command"}, {"timeout_seconds", "reboot_before"}, "action")
        command = action["command"]
        if action["node"] not in names:
            raise ValueError("action references an unknown node")
        if (
            not isinstance(command, list)
            or not command
            or not command[0]
            or any(not isinstance(arg, str) or "\0" in arg for arg in command)
        ):
            raise ValueError("action command must be a nonempty argv list without NUL")
        reboot = action.get("reboot_before", False)
        if type(reboot) is not bool or (reboot and len(nodes) != 1):
            raise ValueError("reboot_before must be a boolean and requires a single-node topology")
        action["timeout_seconds"] = integer(action.get("timeout_seconds", 120), "timeout_seconds", 1, 3600)
    return topology, ports


def sha256(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def run(command, timeout=30, **kwargs):
    return subprocess.run(command, timeout=timeout, check=True, **kwargs)


def verify_image(path, digest, qemu_img, label):
    if not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
        raise ValueError(f"{label} SHA-256 must be 64 hex digits")
    path = path.resolve(strict=True)
    digest = digest.lower()
    if not path.is_file() or sha256(path) != digest:
        raise ValueError(f"{label} SHA-256 mismatch")
    info = json.loads(run([qemu_img, "info", "--output=json", str(path)], stdout=subprocess.PIPE).stdout)
    settings = info.get("format-specific", {}).get("data", {})
    if info["format"] != "qcow2" or info.get("backing-filename") or settings.get("data-file"):
        raise ValueError(f"{label} must be a standalone qcow2 file")
    return GuestImage(path, digest, max(info["virtual-size"], 12 * 1024**3))


def port_in_use(port):
    with socket.socket() as probe:
        try:
            probe.bind(("127.0.0.1", port))
        except OSError as exc:
            if exc.errno != EADDRINUSE:
                raise
            return True
    return False


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def snapshot_artifacts(root, path):
    if not root.is_dir():
        raise ValueError("artifacts must be a staging directory")
    members = sorted(root.rglob("*"))
    if not members:
        raise ValueError("artifacts directory is empty")
    with tarfile.open(path, "w:gz", compresslevel=3) as archive:
        for item in members:
            relative = item.relative_to(root)
            if item.is_symlink() or any(part in (".git", "__pycache__") for part in relative.parts):
                raise ValueError(f"invalid staged path: {relative}")
            if not item.is_file() and not item.is_dir():
                raise ValueError(f"staged path must be a regular file or directory: {relative}")
            archive.add(item, arcname=str(relative), recursive=False)
    binaries = {}
    with tarfile.open(path, "r|gz") as archive:
        for member in archive:
            if member.isfile() and member.name.startswith("bin/"):
                data = archive.extractfile(member)
                with data:
                    digest = hashlib.sha256()
                    for chunk in iter(lambda: data.read(1024 * 1024), b""):
                        digest.update(chunk)
                binaries[member.name] = digest.hexdigest()
    return {"sha256": sha256(path), "bytes": path.stat().st_size, "binaries": binaries}


def read_log(source):
    if not source.exists():
        return ""
    with source.open("rb") as handle:
        data = handle.read(MAX_LOG_BYTES + 1)
    suffix = "\n[output truncated]\n" if len(data) > MAX_LOG_BYTES else ""
    return data[:MAX_LOG_BYTES].decode("utf-8", errors="replace") + suffix


def redact(value, literals):
    for literal in literals:
        value = value.replace(literal, "[redacted]")
    value = re.sub(r"(?im)^([ \t]*authorization[ \t]*[:=][ \t]*).+$", r"\1[redacted]", value)
    value = re.sub(r'(?i)("authorization"\s*:\s*)"(?:[^"\\]|\\.)*"', r'\1"[redacted]"', value)
    value = re.sub(
        r"(?i)([\w-]*(?:password|passwd|secret|token|setup[-_ ]?key)[\w-]*[\s\"']*[=:]\s*).*",
        r"\1[redacted]",
        value,
    )
    value = re.sub(r"(?i)(--(?:setup[-_]key|password|secret|token)\s+)\S+", r"\1[redacted]", value)
    value = re.sub(r"(://)[^/@\s]+:[^/@\s]+@", r"\1[redacted]@", value)
    value = re.sub(r"\bnb[px]_[a-zA-Z0-9]{8,}\b", "[redacted]", value)
    value = re.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
        "[redacted private key]",
        value,
    )
    return value


def save_log(source, destination, literals):
    destination.write_text(redact(read_log(source), literals), encoding="utf-8")


def make_key(path):
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)])
    return path.with_suffix(".pub").read_text(encoding="utf-8").strip().split()[:2]


def make_seed(path, node, index, user_key, tools):
    seed_dir = path / "cidata"
    seed_dir.mkdir()
    host_key_path = path / "host-key"
    host_key = make_key(host_key_path)
    user_data = {
        "users": [{
            "name": GUEST_USER,
            "lock_passwd": True,
            "shell": "/bin/bash",
            "sudo": ["ALL=(ALL) NOPASSWD:ALL"],
            "ssh_authorized_keys": [" ".join(user_key)],
        }],
        "disable_root": True,
        "ssh_pwauth": False,
        "ssh_deletekeys": True,
        "ssh_genkeytypes": ["ed25519"],
        "ssh_keys": {
            "ed25519_private": host_key_path.read_text(encoding="utf-8"),
            "ed25519_public": " ".join(host_key),
        },
    }
    (seed_dir / "user-data").write_text(
        "#cloud-config\n" + json.dumps(user_data) + "\n", encoding="utf-8"
    )
    write_json(seed_dir / "meta-data", {"instance-id": f"netbird-ha-{node['name']}", "local-hostname": node["name"]})
    uplink_mac = f"52:54:00:00:10:{index:02x}"
    cluster_mac = f"52:54:00:00:20:{index:02x}"
    interfaces = {
        "uplink": {
            "match": {"macaddress": uplink_mac},
            "dhcp4": True,
            "dhcp6": False,
            # Restricted SLIRP exposes SSH without meeting every guest's online checks.
            "optional": True,
        },
    }
    if "link_address" in node:
        interfaces["cluster"] = {
            "match": {"macaddress": cluster_mac},
            "addresses": [node["link_address"]],
            "dhcp4": False,
            "dhcp6": False,
            "optional": True,
        }
    write_json(seed_dir / "network-config", {"version": 2, "ethernets": interfaces})
    image = path / "seed.iso"
    if tools["cloud-localds"]:
        run([
            tools["cloud-localds"], "--network-config", str(seed_dir / "network-config"), str(image),
            str(seed_dir / "user-data"), str(seed_dir / "meta-data"),
        ])
    else:
        iso_command = [tools["genisoimage"]] if tools["genisoimage"] else [tools["xorriso"], "-as", "mkisofs"]
        run(iso_command + ["-quiet", "-output", str(image), "-volid", "cidata", "-joliet", "-rock", str(seed_dir)])
    known_hosts = path / "known-hosts"
    known_hosts.write_text(
        f"[127.0.0.1]:{node['ssh_port']} {' '.join(host_key)}\n", encoding="ascii"
    )
    return image, known_hosts, uplink_mac, cluster_mac


def drive(path, options):
    return f"file={str(path).replace(',', ',,')},{options}"


def start_guest(path, node, index, topology, tools, accel, user_key, base_image):
    path.mkdir()
    seed, known_hosts, uplink_mac, cluster_mac = make_seed(path, node, index, user_key, tools)
    overlay = path / "disk.qcow2"
    run([tools["qemu-img"], "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b",
         str(base_image.path), str(overlay), str(base_image.disk_size)])
    command = [
        tools["qemu-system-x86_64"], "-display", "none", "-monitor", "none", "-serial",
        f"file:{path / 'console.log'}", "-name", node["name"], "-machine", "q35",
        "-accel", accel, "-cpu", "host" if accel == "kvm" else "max",
        "-m", str(node["memory_mib"]), "-smp", str(node["vcpus"]), "-boot", "order=c",
        "-drive", drive(overlay, "format=qcow2,if=virtio"),
        "-drive", drive(seed, "format=raw,media=cdrom,readonly=on"),
        "-netdev", f"user,id=sshnet,restrict=on,hostfwd=tcp:127.0.0.1:{node['ssh_port']}-:22",
        "-device", f"virtio-net-pci,netdev=sshnet,mac={uplink_mac}",
    ]
    if "peer_link_port" in topology:
        direction = "listen" if index == 0 else "connect"
        command += [
            "-netdev", f"socket,id=cluster,{direction}=127.0.0.1:{topology['peer_link_port']}",
            "-device", f"virtio-net-pci,netdev=cluster,mac={cluster_mac}",
        ]
    with (path / "qemu.log").open("wb") as log:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    client_options = [
        "-F", "/dev/null", "-i", str(path.parent / "login-key"),
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=4",
        "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
    ]
    return {
        "process": process,
        "path": path,
        "ssh": [tools["ssh"], "-n", "-T", *client_options, "-p", str(node["ssh_port"]), f"{GUEST_USER}@127.0.0.1"],
        "scp": [tools["scp"], "-B", *client_options, "-P", str(node["ssh_port"])],
    }


def ensure_running(guest):
    code = guest["process"].poll()
    if code is not None:
        raise RuntimeError(f"QEMU for {guest['path'].name} exited with {code}")


def wait_for_ssh(guest, deadline):
    with (guest["path"] / "boot.log").open("wb") as log:
        while time.monotonic() < deadline:
            ensure_running(guest)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                attempt = subprocess.run(
                    guest["ssh"] + ["true"], timeout=min(10, remaining),
                    stdout=log, stderr=subprocess.STDOUT, check=False,
                )
            except subprocess.TimeoutExpired:
                continue
            if attempt.returncode == 0:
                return
            time.sleep(1)
    raise TimeoutError(f"timed out waiting for authenticated SSH on {guest['path'].name}")


def provision(guest, archive, archive_digest, provision_timeout):
    deadline = time.monotonic() + provision_timeout
    wait_for_ssh(guest, deadline)
    options = {"stderr": subprocess.STDOUT}
    destination = f"{GUEST_USER}@127.0.0.1:{GUEST_HOME}/staged.tar.gz"
    with (guest["path"] / "setup.log").open("wb") as log:
        run(guest["ssh"] + ["cloud-init status --wait --long"], timeout=provision_timeout, stdout=log, **options)
        run(guest["scp"] + [str(archive), destination], timeout=provision_timeout, stdout=log, **options)
        marker = shlex.quote(MARKER)
        remote = (
            f"printf '%s  %s\\n' {archive_digest} {GUEST_HOME}/staged.tar.gz | sha256sum -c --status && "
            f"mkdir -m 700 {GUEST_WORK} && "
            f"tar --no-same-owner --no-same-permissions -xzf {GUEST_HOME}/staged.tar.gz -C {GUEST_WORK} && "
            f"rm {GUEST_HOME}/staged.tar.gz && "
            f"sudo -n install -o root -g root -m 0600 /dev/null {marker}"
        )
        run(guest["ssh"] + [remote], timeout=provision_timeout, stdout=log, **options)
    with (guest["path"] / "guest.log").open("wb") as log:
        remote = (
            "set -e; uname -a; cat /etc/os-release; systemd-detect-virt --vm; "
            "ip -brief address; dpkg-query -W -f='${binary:Package}\t${Version}\n'"
        )
        run(guest["ssh"] + [remote], timeout=30, stdout=log, **options)


def execute_action(guest, action, log_file):
    timeout = action["timeout_seconds"]
    # All user-provided arguments reach the guest as individually quoted argv.
    command = shlex.join(["timeout", "--kill-after=5s", f"{timeout}s", *action["command"]])
    with log_file.open("wb") as log:
        if action.get("reboot_before"):
            reboot_guest(guest, timeout, log)
        result = subprocess.run(
            guest["ssh"] + [f"cd {GUEST_WORK} && exec {command}"], timeout=timeout + 15,
            stdout=log, stderr=subprocess.STDOUT, check=False,
        )
    return result.returncode


def reboot_guest(guest, timeout, log):
    boot_id_command = guest["ssh"] + ["cat /proc/sys/kernel/random/boot_id"]
    initial = run(boot_id_command, timeout=10, stdout=subprocess.PIPE, stderr=log).stdout.strip()
    if not initial:
        raise RuntimeError("cannot determine the QEMU guest boot identity")
    reboot = subprocess.run(
        guest["ssh"] + ["sudo -n systemctl reboot --no-block"], timeout=12,
        stdout=log, stderr=subprocess.STDOUT, check=False,
    )
    # The valid request can close SSH before its exit status is received.
    # A successful action still requires an independently observed new boot.
    if reboot.returncode not in (0, 255):
        raise RuntimeError("the QEMU guest rejected its reboot request")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ensure_running(guest)
        try:
            attempt = subprocess.run(
                boot_id_command, timeout=6, stdout=subprocess.PIPE, stderr=log, check=False,
            )
        except subprocess.TimeoutExpired:
            continue
        current = attempt.stdout.strip()
        if attempt.returncode == 0 and current and current != initial:
            command = shlex.join(["sudo", "-n", "install", "-o", "root", "-g", "root", "-m",
                                  "0600", "/dev/null", MARKER])
            run(guest["ssh"] + [command], timeout=10, stdout=log, stderr=subprocess.STDOUT)
            return
        time.sleep(1)
    raise TimeoutError(f"timed out waiting for the rebooted QEMU guest {guest['path'].name}")


def provision_peer_ssh(path, topology, guests):
    """Give the first guest its own one-run login on the private link."""
    first, second = topology["nodes"]
    controller, target = guests[first["name"]], guests[second["name"]]
    source_ip = ipaddress.IPv4Interface(first["link_address"]).ip
    target_ip = ipaddress.IPv4Interface(second["link_address"]).ip
    private_key = path / "fixture-peer-key"
    public_key = make_key(private_key)
    fixtures = {
        "signal": ("stage04_signal.py", "signal-ha-lab.json"),
        "management": ("stage05_management.py", "management-ha-lab.json"),
        "edge": ("stage06_edge.py", "edge-lab.json"),
        "soak": ("stage08_ha.py", "edge-lab.json"),
    }
    script, config = fixtures[topology.get("peer_link_ssh_fixture", "signal")]
    command = (
        f"/usr/bin/sudo -n -- /usr/bin/python3 {GUEST_WORK}/guest/{script} "
        f'--config {GUEST_WORK}/{config} remote-control "$SSH_ORIGINAL_COMMAND"'
    )
    forced = command.replace("\\", "\\\\").replace('"', '\\"')
    authorization = f'from="{source_ip}",restrict,command="{forced}" {" ".join(public_key)}'
    authorized_keys = f"{GUEST_HOME}/.ssh/authorized_keys"
    append_key = f"printf '\\n%s\\n' {shlex.quote(authorization)} >> {authorized_keys}"
    run(target["ssh"] + [append_key], timeout=20)
    known_hosts = path / "fixture-peer-known-hosts"
    host_public = (target["path"] / "known-hosts").read_text(encoding="ascii").split()[1:3]
    known_hosts.write_text(f"{target_ip} {' '.join(host_public)}\n", encoding="ascii")
    for credential in (private_key, known_hosts):
        destination = f"{GUEST_USER}@127.0.0.1:{GUEST_HOME}/.ssh/{credential.name}"
        run(controller["scp"] + [str(credential), destination], timeout=30)


def stop_guests(guests):
    for guest in guests.values():
        if guest["process"].poll() is not None:
            continue
        try:
            subprocess.run(
                guest["ssh"] + ["sudo -n systemctl poweroff"], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=10, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
    for guest in guests.values():
        process = guest["process"]
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def execute(args):
    topology, ports = load_topology(args.topology)
    if (args.peer_image is None) != (args.peer_image_sha256 is None):
        raise ValueError("--peer-image and --peer-image-sha256 must be provided together")
    if len(topology["nodes"]) != 2 and (args.peer_image or args.peer_artifacts):
        raise ValueError("a peer image or peer artifacts require two nodes")
    tools = {name: shutil.which(name) for name in (
        "qemu-system-x86_64", "qemu-img", "ssh", "scp", "ssh-keygen", "cloud-localds", "genisoimage", "xorriso",
    )}
    mandatory = ("qemu-system-x86_64", "qemu-img", "ssh", "scp", "ssh-keygen")
    missing = [name for name in mandatory if not tools[name]]
    if not any(tools[name] for name in ("cloud-localds", "genisoimage", "xorriso")):
        missing.append("cloud-localds, genisoimage or xorriso")
    if missing:
        raise ValueError("missing host programs: " + ", ".join(missing))
    if args.accel == "auto":
        args.accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
    image = verify_image(args.image, args.image_sha256, tools["qemu-img"], "guest image")
    peer_image = None
    if args.peer_image:
        peer_image = verify_image(args.peer_image, args.peer_image_sha256, tools["qemu-img"], "peer image")
    active_ports = sorted(port for port in ports if port_in_use(port))
    if active_ports:
        raise ValueError(f"host loopback ports already in use: {active_ports}")
    args.artifacts = args.artifacts.resolve(strict=True)
    artifact_roots = [args.artifacts]
    if args.peer_artifacts:
        args.peer_artifacts = args.peer_artifacts.resolve(strict=True)
        if args.peer_artifacts.is_relative_to(args.artifacts) or args.artifacts.is_relative_to(args.peer_artifacts):
            raise ValueError("primary and peer artifact directories must be disjoint")
        artifact_roots.append(args.peer_artifacts)
    args.output = args.output.resolve()
    if any(args.output.is_relative_to(root) for root in artifact_roots):
        raise ValueError("evidence directory must be outside the staged artifact trees")
    literals = []
    if args.redact_from:
        literals = sorted(
            {part for part in args.redact_from.read_text(encoding="utf-8").splitlines() if part},
            key=len, reverse=True,
        )
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    metadata = {
        "image": image.evidence(),
        "qemu": run([tools["qemu-system-x86_64"], "--version"], stdout=subprocess.PIPE).stdout.decode().splitlines()[0],
        "accel": args.accel,
        "nodes": topology["nodes"],
        "actions": [
            {
                "index": index, "node": action["node"], "status": "UNVERIFIED",
                "command": redact(shlex.join(action["command"]), literals),
                "timeout_seconds": action["timeout_seconds"],
                **({"reboot_before": True} if action.get("reboot_before") else {}),
            }
            for index, action in enumerate(topology["actions"], 1)
        ],
        "result": "FAIL",
    }
    if "peer_link_port" in topology:
        metadata["peer_link_port"] = topology["peer_link_port"]
    if peer_image:
        metadata["peer_image"] = {"node": topology["nodes"][1]["name"], **peer_image.evidence()}
    if topology.get("peer_link_ssh"):
        metadata["peer_link_ssh"] = True
        metadata["peer_link_ssh_fixture"] = topology.get("peer_link_ssh_fixture", "signal")
    with tempfile.TemporaryDirectory(prefix="netbird-ha-qemu-") as local:
        path = Path(local)
        guests = {}
        try:
            user_key = make_key(path / "login-key")
            archive = path / "staged.tar.gz"
            metadata["artifacts"] = snapshot_artifacts(args.artifacts, archive)
            peer_archive = None
            if args.peer_artifacts:
                peer_archive = path / "peer-staged.tar.gz"
                metadata["peer_artifacts"] = snapshot_artifacts(args.peer_artifacts, peer_archive)
                metadata["peer_artifacts"]["node"] = topology["nodes"][1]["name"]
            for index, node in enumerate(topology["nodes"]):
                name = node["name"]
                base_image = peer_image if index == 1 and peer_image else image
                guests[name] = start_guest(path / name, node, index, topology, tools, args.accel, user_key, base_image)
                if index == 0 and "peer_link_port" in topology:
                    deadline = time.monotonic() + 10
                    while not port_in_use(topology["peer_link_port"]):
                        ensure_running(guests[name])
                        if time.monotonic() >= deadline:
                            raise TimeoutError("QEMU peer socket did not start listening")
                        time.sleep(0.1)
            for index, guest in enumerate(guests.values()):
                peer = index == 1 and peer_archive is not None
                staged = peer_archive if peer else archive
                source = metadata["peer_artifacts"] if peer else metadata["artifacts"]
                provision(guest, staged, source["sha256"], topology["boot_timeout_seconds"])
            if topology.get("peer_link_ssh"):
                provision_peer_ssh(path, topology, guests)
            for action, action_result in zip(topology["actions"], metadata["actions"], strict=True):
                name = action["node"]
                index = action_result["index"]
                print(f"Running guest action {index} on {name}", flush=True)
                start = time.monotonic()
                action_result["status"] = "FAIL"
                log_name = f"action-{index:02d}-{name}.log"
                try:
                    code = execute_action(guests[name], action, path / log_name)
                    action_result["exit_code"] = code
                    if code != 0:
                        ensure_running(guests[name])
                        raise RuntimeError(f"action {index} returned {code} on {name}")
                    action_result["status"] = "PASS"
                finally:
                    action_result["elapsed_seconds"] = round(time.monotonic() - start, 3)
                    save_log(path / log_name, args.output / log_name, literals)
            metadata["result"] = "PASS"
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
            # CalledProcessError renders argv, which may include accidental credentials.
            if isinstance(exc, subprocess.CalledProcessError):
                message = f"{Path(exc.cmd[0]).name} returned {exc.returncode}"
            elif isinstance(exc, subprocess.TimeoutExpired):
                message = f"{Path(exc.cmd[0]).name} timed out after {exc.timeout} seconds"
            else:
                message = str(exc) or "interrupted"
            metadata["error"] = redact(message, literals)
        finally:
            stop_guests(guests)
            for name, guest in guests.items():
                for log_name in ("boot.log", "setup.log", "guest.log", "console.log", "qemu.log"):
                    save_log(guest["path"] / log_name, args.output / f"{name}-{log_name}", literals)
            write_json(args.output / "run.json", metadata)
    print(f"{metadata['result']} {args.output / 'run.json'}")
    if "error" in metadata:
        print(metadata["error"])
    return 0 if metadata["result"] == "PASS" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, type=Path, help="verified local cloud image (qcow2)")
    parser.add_argument("--image-sha256", required=True, help="locked SHA-256 from the trusted image manifest")
    parser.add_argument("--peer-image", type=Path, help="different verified qcow2 image for the second node")
    parser.add_argument("--peer-image-sha256", help="locked SHA-256 of the second node's image")
    parser.add_argument("--topology", required=True, type=Path, help="lab topology JSON")
    parser.add_argument("--artifacts", required=True, type=Path, help="staged files for the first node or both nodes")
    parser.add_argument("--peer-artifacts", type=Path, help="separately staged directory copied only to the second node")
    parser.add_argument("--output", required=True, type=Path, help="new directory for redacted run evidence")
    parser.add_argument("--redact-from", type=Path, help="optional protected file with one fixture secret per line")
    parser.add_argument("--accel", choices=("auto", "kvm", "tcg"), default="auto")
    os.umask(0o077)
    try:
        return execute(parser.parse_args())
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"preflight failed: {exc}\n")


def stop_signal(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop_signal)
    raise SystemExit(main())
