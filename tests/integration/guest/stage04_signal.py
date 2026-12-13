# stage04_signal.py|tests/integration/guest/stage04_signal.py|rev 0.1.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Control two isolated Signal test guests and report native HA qualification."""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import time

from stage01 import GEO_FIXTURES, GuestHTTP, LabError, checked_command, emit, require_guest, store_private


WORK = Path("/run/netbird-ha-stage04")
USER_SSH = Path("/home/netbirdlab/.ssh")
SERVICE = "netbird-stage04-signal"
REDIS = "netbird-stage04-redis"
PRIMARY = "stage04-main"
ISOLATED = "stage04-isolated"
LEASE_SECONDS = 9
PORTS = ("signal_port", "metrics_port", "redis_port", "combined_health_port", "combined_stun_port")


def build_inputs(output):
    """Generate disposable lab credentials before the host stages guest inputs."""
    output.mkdir(mode=0o700)
    store_private(output / "redis-password", secrets.token_hex(24) + "\n")
    store_private(output / "envelope-key", secrets.token_hex(32) + "\n")
    checked_command([
        "openssl", "genpkey", "-algorithm", "ed25519", "-out", str(output / "issuer.pem"),
    ], "generate lab issuer", timeout=10)
    (output / "issuer.pem").chmod(0o600)


def load_config(path):
    config = json.loads(path.read_text(encoding="utf-8"))
    fields = set(PORTS) | {"signal", "combined", "redis", "probe", "credentials", "left", "right"}
    if not isinstance(config, dict) or config.keys() != fields:
        raise LabError("Signal fixture configuration fields are invalid")
    ips = [ipaddress.IPv4Address(config[role]) for role in ("left", "right")]
    if len(set(ips)) != 2 or any(not ip.is_private or ip.is_loopback for ip in ips):
        raise LabError("Signal fixture requires two private guest NIC addresses")
    ports = [config[field] for field in PORTS]
    if any(type(val) is not int or not 1024 <= val <= 65535 or val == 10000 for val in ports) or len(set(ports)) != len(ports):
        raise LabError("Signal fixture ports must be distinct and reserve compatibility port 10000")
    root = path.resolve().parent
    for field in ("signal", "combined", "redis", "probe", "credentials"):
        value = config[field]
        if not isinstance(value, str) or not value:
            raise LabError(f"stage the Signal fixture {field}")
        artifact = (root / value).resolve()
        if not artifact.is_relative_to(root):
            raise LabError(f"Signal fixture {field} escaped the staging root")
        usable = artifact.is_dir() if field == "credentials" else artifact.is_file() and os.access(artifact, os.X_OK)
        if not usable:
            raise LabError(f"missing or unusable staged {field}")
        config[field] = str(artifact)
    config["root"] = root
    return config


def assert_role(config, role):
    info = json.loads(checked_command(["ip", "-json", "addr", "show"], "guest role interface"))
    addresses = {ip.get("local") for interface in info for ip in interface.get("addr_info", [])}
    other = "right" if role == "left" else "left"
    if config[role] not in addresses or config[other] in addresses:
        raise LabError("Signal fixture role does not match this guest NIC")


def init_node(config):
    WORK.mkdir(mode=0o700, exist_ok=True)
    source = Path(config["credentials"])
    for name in ("redis-password", "envelope-key", "issuer.pem"):
        dst = WORK / name
        if not dst.exists():
            original = source / name
            if original.is_symlink() or not original.is_file() or original.stat().st_mode & 0o077:
                raise LabError("stage private ephemeral fixture credentials with mode 0600")
            store_private(dst, original.read_text(encoding="ascii"))
    if not re.fullmatch("[0-9a-f]{48}", (WORK / "redis-password").read_text().strip()):
        raise LabError("fixture Redis credential format is invalid")
    if not re.fullmatch("[0-9a-f]{64}", (WORK / "envelope-key").read_text().strip()):
        raise LabError("fixture envelope key format is invalid")


def put(path, content):
    if path.exists():
        path.unlink()
    store_private(path, content)
    return path


def signal_config(config, role, mode):
    return put(WORK / f"{mode}.json", json.dumps({
        "redisAddress": "127.0.0.1:1" if mode == "bad" else f"{config['left']}:{config['redis_port']}",
        "redisUsername": "stage04", "redisPasswordFile": str(WORK / "redis-password"),
        "namespace": ISOLATED if mode == "isolated" else PRIMARY, "instanceID": role,
        "leaseTTL": f"{LEASE_SECONDS}s", "timeout": "1s",
        "signingKeyFile": str(WORK / "envelope-key"),
    }))


def issuer_public():
    der = checked_command([
        "openssl", "pkey", "-in", str(WORK / "issuer.pem"), "-pubout", "-outform", "DER",
    ], "read lab issuer public key", timeout=8)
    if len(der) != 44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise LabError("the lab issuer does not contain an Ed25519 public key")
    return base64.b64encode(der[12:]).decode("ascii")


def standalone(config, ha_file):
    return [
        config["signal"], "run", "--signal-ha-config", str(ha_file),
        "--port", str(config["signal_port"]), "--metrics-port", str(config["metrics_port"]),
        "--log-level", "warn", "--log-file", "console",
        "--peer-auth-public-keys", issuer_public(), "--peer-auth-required",
        "--peer-auth-hostnames", f"{config['left']},{config['right']}",
    ]


def combined(config, ha_file):
    data = WORK / "combined-data"
    data.mkdir(mode=0o700, exist_ok=True)
    for name, pin in GEO_FIXTURES.items():
        source = config["root"] / "geo" / name
        with source.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != pin:
                raise LabError("combined geolocation fixture checksum mismatch")
        shutil.copyfile(source, data / name)
    addr = f"{config['right']}:{config['signal_port']}"
    file = put(WORK / "combined.yml", json.dumps({"server": {
        "listenAddress": addr, "exposedAddress": f"http://{addr}",
        "healthcheckAddress": f"{config['right']}:{config['combined_health_port']}",
        "metricsPort": config["metrics_port"], "stunPorts": [config["combined_stun_port"]],
        "logFile": "console", "logLevel": "warn", "dataDir": str(data),
        "disableAnonymousMetrics": True, "disableGeoliteUpdate": True,
        "store": {"engine": "sqlite", "encryptionKey": base64.b64encode(secrets.token_bytes(32)).decode()},
        "auth": {"issuer": f"http://{addr}/oauth2"},
        "signalHAConfigFile": str(ha_file),
        "peerAuth": {
            "signingKeyFile": str(WORK / "issuer.pem"), "required": True,
            "hostnames": [config["left"], config["right"]],
        },
    }}))
    return [config["combined"], "--config", str(file)]


def run_unit(unit, command):
    subprocess.run(["systemctl", "reset-failed", unit], capture_output=True, timeout=6, check=False)
    checked_command([
        "systemd-run", "--quiet", "--unit", unit, "--property=Type=exec",
        "--property=TimeoutStopSec=6s", "--property=RuntimeMaxSec=420s", "--", *command,
    ], f"start {unit}", timeout=15)


def stop_unit(unit):
    result = subprocess.run(["systemctl", "stop", unit], capture_output=True, timeout=12, check=False)
    if result.returncode:
        state = subprocess.run(["systemctl", "show", "--property=LoadState", "--value", unit],
                               capture_output=True, timeout=6, check=False)
        if state.stdout.strip() != b"not-found":
            raise LabError(f"failed to stop {unit}")


def wait_ready(host, port, expected=204):
    deadline = time.monotonic() + 12
    http = GuestHTTP(f"http://{host}:{port}")
    while time.monotonic() < deadline:
        try:
            status, _, _ = http.call("/health/signal-ha")
            if status == expected:
                return
        except OSError:
            pass
        time.sleep(0.15)
    raise LabError("Signal HA readiness deadline expired")


def start_signal(config, role, mode):
    cfg = signal_config(config, role, mode)
    if mode == "bad":
        process = subprocess.run(standalone(config, cfg), capture_output=True, timeout=12, check=False)
        if process.returncode == 0:
            raise LabError("Signal unexpectedly accepted unavailable Redis")
        for port in (config["signal_port"], 10000, config["metrics_port"]):
            with socket.socket() as check:
                check.settimeout(1)
                if check.connect_ex((config[role], port)) == 0:
                    raise LabError("failed startup left a Signal listener behind")
        return
    run_unit(SERVICE, combined(config, cfg) if mode == "combined" else standalone(config, cfg))
    wait_ready(config[role], config["signal_port"])


def redis_command(config):
    password = (WORK / "redis-password").read_text().strip()
    acl = put(WORK / "redis.acl", f"user default off\nuser stage04 on >{password} ~* &* +@all\n")
    file = put(WORK / "redis.conf", "\n".join((
        f"bind {config['left']}", f"port {config['redis_port']}",
        f"dir {WORK}", f"aclfile {acl}", 'save ""', "appendonly no",
        "daemonize no", "protected-mode yes", "",
    )))
    return config["redis"], str(file)


def start_redis(config):
    run_unit(REDIS, redis_command(config))
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((config["left"], config["redis_port"]), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    raise LabError("native Redis readiness deadline expired")


def remote_control(config, operation):
    assert_role(config, "right")
    init_node(config)
    if operation == "stop":
        stop_unit(SERVICE)
    elif operation == "crash":
        checked_command(["systemctl", "kill", "--kill-whom=main", "--signal=SIGKILL", SERVICE],
                        "crash the second Signal fixture", timeout=8)
        stop_unit(SERVICE)
    elif operation in {"start", "isolated", "combined", "bad"}:
        start_signal(config, "right", operation)
    else:
        raise LabError("unknown isolated peer lifecycle action")


def control_peer(config, operation):
    return checked_command([
        "ssh", "-n", "-T", "-F", "/dev/null", "-i", str(USER_SSH / "fixture-peer-key"),
        "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "IdentityAgent=none",
        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={USER_SSH / 'fixture-peer-known-hosts'}",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=4",
        f"netbirdlab@{config['right']}", operation,
    ], "private peer lifecycle action", timeout=20)


def qualify(config):
    assert_role(config, "left")
    init_node(config)
    try:
        start_redis(config)
        start_signal(config, "left", "start")
        control_peer(config, "start")
        fixture = put(WORK / "probe.json", json.dumps({
            "left": config["left"], "right": config["right"], "signal_port": config["signal_port"],
            "redis_port": config["redis_port"],
            "redis_credential": str(WORK / "redis-password"), "issuer": str(WORK / "issuer.pem"),
            "primary_namespace": PRIMARY, "isolated_namespace": ISOLATED,
            "lease_seconds": LEASE_SECONDS, "redis_config": str(WORK / "redis.conf"),
            "redis_binary": config["redis"],
        }))
        result = subprocess.run(
            [config["probe"], "-test.v", "-test.timeout=240s", "-fixture", str(fixture)],
            capture_output=True, text=True, timeout=255, check=False,
        )
        for case in re.findall(r"^CASE_PASS ([a-z_]+)$", result.stdout, re.MULTILINE):
            emit(case, "PASS")
        if result.returncode or "--- PASS: TestSignalQEMUPair " not in result.stdout:
            trace = sorted(set(re.findall(r"signal_ha_test\.go:\d+", result.stdout + result.stderr)))
            raise LabError(f"peer probe exited {result.returncode} at {', '.join(trace) or 'unknown assertion'}")
    finally:
        try:
            control_peer(config, "stop")
        finally:
            try:
                stop_unit(SERVICE)
            finally:
                stop_unit(REDIS)
    emit("signal_ha_two_guest_cleanup", "PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("action", choices=("build-inputs", "remote-control", "qualify"))
    parser.add_argument("argument", nargs="?")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "build-inputs":
            if not args.argument:
                raise LabError("provide a new fixture credential directory")
            build_inputs(Path(args.argument))
            return 0
        require_guest()
        if args.config is None:
            raise LabError("a staged Signal fixture configuration is required")
        config = load_config(args.config)
        if args.action == "remote-control":
            remote_control(config, args.argument)
        else:
            qualify(config)
    except (OSError, ValueError, subprocess.TimeoutExpired, LabError) as exc:
        emit("stage04_signal_fixture", "FAIL", reason=str(exc))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
