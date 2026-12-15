# stage06_turn.py|tests/integration/guest/stage06_turn.py|rev 0.85.1

"""Qualify the installed native coturn service and Management REST credentials."""

import base64
import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

from stage01 import GuestHTTP, LabError, bootstrap_owner, checked_command, create_setup_key, emit, require_guest, store_private
from stage03_transport import prepare_geo
from version_probe import local_file


TURN_UNIT = "netbird-ha-coturn.service"
COMBINED_UNIT = "netbird-ha-server.service"
STANDALONE_UNIT = "netbird-ha-turn-probe-standalone.service"
UNITS = Path("/etc/systemd/system")
TURN_IP = "192.0.2.10"
TURN_PORT = 13479
RELAY_PORTS = (14100, 14119)
MANAGEMENT_PORT = 18150
STANDALONE_PORT = 18151
LOOPBACK = "127.0.0.1"
TURN_DIGEST = "eae88c04ade43194b819b6234efbad084bef947c5d400740c549bc3943e06e76"
RUNTIME_PACKAGES = {
    "libevent-2.1-7t64_2.1.13-stable-1~deb13u1_amd64.deb": "9a2a9a6c4ceaafe280f8f39ffa217bb50719c5e79feb75f412755c4036a76ca0",
    "libevent-core-2.1-7t64_2.1.13-stable-1~deb13u1_amd64.deb": "faa7d20cc8fa05ac3b0497065fa60bc920eacd3711ff039649d43a7aa34421ce",
    "libevent-extra-2.1-7t64_2.1.13-stable-1~deb13u1_amd64.deb": "57ed9e9c63bd9f77633210d4abca21384439cac103cd1d430356f05ea3ec3278",
    "libevent-openssl-2.1-7t64_2.1.13-stable-1~deb13u1_amd64.deb": "4e641a6c93c9159c69162c1366499c39b0f4b7e9cd18bb64abfa0d8f06e57c3a",
    "libevent-pthreads-2.1-7t64_2.1.13-stable-1~deb13u1_amd64.deb": "58967d9d98cd88484d665ae963b4657a8a55b7c04b1c054faef6062d09c44771",
    "libmicrohttpd12t64_1.0.1-4_amd64.deb": "e4161f63d26b4835a79b936f50b4cc90fb10b718f3b6623ac609856adde4c76b",
    "libsqlite3-0_3.46.1-7+deb13u2_amd64.deb": "0a459adaffd901109f7811ab65f58e7a957b4907d05539cf3d1184efdcde0468",
}


def check_digest(path, digest):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise LabError("a staged coturn runtime input failed digest verification")


def install_runtime(source):
    packages = [local_file(source, f"packages/{name}") for name in RUNTIME_PACKAGES]
    for path, digest in zip(packages, RUNTIME_PACKAGES.values(), strict=True):
        check_digest(path, digest)
    checked_command(["dpkg", "--install", *map(str, packages)], "install pinned coturn runtime packages", timeout=60)


@contextlib.contextmanager
def isolated_turn_network():
    link = "nbha06turn"
    checked_command(["ip", "link", "add", link, "type", "dummy"], "create the isolated coturn fixture link")
    try:
        for address in (TURN_IP, "192.0.2.20", "192.0.2.30"):
            checked_command(["ip", "address", "add", f"{address}/32", "dev", link], "configure the coturn fixture address")
        checked_command(["ip", "link", "set", link, "up"], "enable the coturn fixture link")
        yield
    finally:
        checked_command(["ip", "link", "del", link], "remove the coturn fixture link")


@contextlib.contextmanager
def installed_units():
    managed = (TURN_UNIT, COMBINED_UNIT)
    if any((UNITS / name).exists() for name in managed):
        raise LabError("coturn fixtures require a fresh dedicated QEMU guest")
    try:
        yield
    finally:
        created = [name for name in managed if (UNITS / name).exists()]
        if created:
            checked_command(["systemctl", "stop", *created], "stop the installed coturn fixture services", timeout=45)
            for name in created:
                (UNITS / name).unlink()
            checked_command(["systemctl", "daemon-reload"], "release the installed coturn fixture units", timeout=15)


def unit_status(unit, property_name):
    return checked_command(["systemctl", "show", "--property", property_name, "--value", unit],
                           "read native unit status", timeout=5).decode().strip()


def wait_service(unit, name, check):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        state = unit_status(unit, "ActiveState")
        if state in {"failed", "inactive"}:
            raise LabError(f"{name} failed to start ({unit_status(unit, 'Result')})")
        try:
            result = check()
            if result:
                return result
        except (LabError, OSError):
            pass
        time.sleep(0.2)
    raise LabError(f"{name} did not pass the readiness deadline")


def socket_ready(address, port):
    with socket.create_connection((address, port), timeout=1):
        return True


def assert_unit_user(unit, name):
    uid = pwd.getpwnam(name).pw_uid
    pid = int(unit_status(unit, "MainPID"))
    status = Path(f"/proc/{pid}/status").read_text().splitlines()
    effective = next(line.split()[1:3] for line in status if line.startswith("Uid:"))
    if uid == 0 or pid <= 1 or effective != [str(uid), str(uid)]:
        raise LabError("a coturn fixture service is not using its configured unprivileged identity")


def key():
    return base64.b64encode(secrets.token_bytes(32)).decode()


def prepare_units(work, source, secrets_pair, relay_secret):
    raise LabError("pre-cutover identity scenario retired; use the revision acceptance fixtures")


def owned_file(path, content, identity):
    store_private(path, content)
    os.chown(path, identity.pw_uid, identity.pw_gid)


def owned_turn_settings(work, config, mode, secret, identity):
    secret_file = work / f"{mode}-turn-secret"
    owned_file(secret_file, secret + "\n", identity)
    owned_file(config, json.dumps({"secretFile": str(secret_file), "credentialsTTL": "12s",
                                  "uris": [f"turn:{TURN_IP}:{TURN_PORT}?transport=udp"]}), identity)


def assert_private_install(root):
    installed = root / "service-config/coturn.conf"
    info = installed.lstat()
    owner = pwd.getpwnam("nbha-coturn")
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o640 \
            or (info.st_uid, info.st_gid) != (0, owner.pw_gid):
        raise LabError("native coturn configuration has unsafe permissions")


def wait_management(unit, port):
    raise LabError("pre-cutover identity scenario retired; use the revision acceptance fixtures")


def run_probe(work, source, unit, port, mode):
    http, discovery = wait_management(unit, port)
    assert_unit_user(unit, "nbha-server")
    _, _, _, token = bootstrap_owner(http, discovery, None, f"stage06-turn-{mode}")
    setup = work / f"{mode}-setup-key"
    store_private(setup, create_setup_key(http, token, f"stage06-turn-{mode}"))
    fixture = work / f"{mode}-turn-probe.json"
    store_private(fixture, json.dumps({"management_address": f"{LOOPBACK}:{port}", "setup_key_file": str(setup)}))
    binary = local_file(source, "bin/stage06-turn.test")
    result = subprocess.run([str(binary), "-test.v", "-test.timeout=32s", "-fixture", str(fixture)],
                            timeout=38, check=False, capture_output=True, text=True)
    names = {"turn_independent_stun_binding", "turn_management_issued_allocation_and_udp_relay",
             "turn_refresh_before_expiry_and_old_credential_rejection"}
    for line in result.stdout.splitlines():
        short = line.removeprefix("CASE_PASS ")
        if short in names:
            emit(short, "PASS", mode=mode)
            names.remove(short)
    if result.returncode or names:
        names_only = [line.strip().split(": ", 1)[0] for line in result.stdout.splitlines()
                      if line.strip().startswith("turn_test.go:") and line.strip().split(":", 2)[1].isdigit()]
        location = ", ".join(names_only[:4]) or "no assertion location"
        raise LabError(f"{mode} TURN probe exited {result.returncode} ({location})")


@contextlib.contextmanager
def standalone_management(work, root, source, secret, identity):
    raise LabError("pre-cutover identity scenario retired; use the revision acceptance fixtures")


def check_journal(secrets_to_hide):
    units = (TURN_UNIT, COMBINED_UNIT, STANDALONE_UNIT)
    output = checked_command(["journalctl", "--no-pager", "--output=cat", *(item for unit in units for item in ("-u", unit))],
                             "check coturn fixture journal for credential disclosure", timeout=15)
    if any(value.encode() in output for value in secrets_to_hide):
        raise LabError("a coturn fixture service emitted a configured secret")
    emit("turn_service_logs_secrets_absent", "PASS", services=len(units))


def run(source):
    require_guest()
    install_runtime(source)
    with tempfile.TemporaryDirectory(dir="/var/lib", prefix="nbha06-turn-") as tmp:
        work = Path(tmp)
        work.chmod(0o755)
        secrets_pair = (secrets.token_hex(32), secrets.token_hex(32))
        relay_secret = secrets.token_urlsafe(32)
        with isolated_turn_network(), installed_units():
            root, identity = prepare_units(work, source, secrets_pair, relay_secret)
            checked_command(["systemctl", "start", TURN_UNIT, COMBINED_UNIT], "start installed TURN and Combined units", timeout=22)
            wait_service(TURN_UNIT, "native coturn", lambda: socket_ready(TURN_IP, TURN_PORT))
            assert_unit_user(TURN_UNIT, "nbha-coturn")
            emit("turn_native_systemd_readiness_and_permissions", "PASS", coturn_version="4.19.2")
            run_probe(work, source, COMBINED_UNIT, MANAGEMENT_PORT, "combined")
            with standalone_management(work, root, source, secrets_pair[1], identity):
                run_probe(work, source, STANDALONE_UNIT, STANDALONE_PORT, "standalone")
            emit("turn_overlapping_coturn_credential_rotation", "PASS", overlap_count=2)
            check_journal((*secrets_pair, relay_secret))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run(Path.cwd()))
    except LabError as exc:
        emit("stage06_turn", "FAIL", reason=str(exc))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        emit("stage06_turn", "FAIL", reason=f"fixture error ({type(exc).__name__})")
    sys.exit(1)
