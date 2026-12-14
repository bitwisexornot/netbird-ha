# stage06_edge_install.py|tests/integration/guest/stage06_edge_install.py|rev 1.0.0
"""Exercise native Traefik activation, TLS rotation, permissions and reboot in QEMU."""

import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import time

from installer_postgres import preinstalled_postgres
from stage01 import GEO_FIXTURES, LabError, checked_command, emit, require_guest, store_private


WORK = Path("/var/lib/netbird-ha-stage06-edge-installer")
APP = "netbird-ha-server.service"
EDGE = "netbird-ha-traefik.service"
UNITS = Path("/etc/systemd/system")
TRAEFIK_SHA256 = "aab2e9145e7693e6d097d2bd4ef4e3606292e7c569b2774e7a62f812ed53a5c8"
HOST = "installer.stage06.test"
APP_PORT = 19841
PUBLIC_PORT = 19842
PROBE_PORT = 19843
HEALTH_PORT = 19844
METRICS_PORT = 19845
STUN_PORT = 19846
LOG_FIELDS = {"RouterName", "ServiceName", "ServiceAddr", "RequestProtocol", "DownstreamStatus"}
LOG_ENVELOPE = {"time", "level", "msg"}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(name, value):
    path = WORK / name
    store_private(path, json.dumps(value))
    return path


def install_tool(source, tool, option, path, action, expected_error=None):
    command = [sys.executable, str(source / "native" / tool), option, str(path), action]
    process = subprocess.run(command, capture_output=True, check=False, timeout=100)
    if expected_error is None:
        if process.returncode:
            # Attribute startup failures to the checked installer diagnostic,
            # without publishing configuration, subprocess logs or input values.
            reason = {
                b"does not pass": "readiness failure",
                b"readiness": "readiness failure",
                b"exit 1": "unit start failure",
                b"certificate": "certificate validation",
                b"ABI": "platform validation",
            }
            diagnostic = next((label for token, label in reason.items() if token in process.stderr), "input or unit failure")
            service = next((unit for unit in (APP, EDGE) if unit.encode() in process.stderr), "")
            if service:
                journal = subprocess.run(["journalctl", "-b", "-u", service, "--no-pager", "-o", "cat"],
                                         capture_output=True, check=False, timeout=10).stdout.lower()
                labels = {
                    b"field not found": "unknown configuration member",
                    b"address already in use": "listener conflict",
                    b"permission denied": "protected path access",
                    b"failed to decode": "configuration parse",
                    b"failed to start management server": "Management startup",
                    b"could not initialize geolocation": "Management geolocation",
                    b"no such host": "issuer resolution",
                    b"command traefik error": "Traefik startup",
                    b"failed to run": "application startup",
                }
                hint = next((label for token, label in labels.items() if token in journal), "")
                diagnostic = " · ".join(part for part in (service, diagnostic, hint) if part)
            raise LabError(f"native {tool} {action} failed ({diagnostic})")
        return
    if process.returncode == 0 or expected_error not in process.stderr:
        raise LabError(f"native {tool} {action} failed to refuse the expected invalid input")


def make_certificate(label):
    key = WORK / f"{label}.key"
    cert = WORK / f"{label}.crt"
    checked_command(
        ["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3",
         "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
         "-keyout", str(key), "-out", str(cert)],
        "generate disposable QEMU edge certificate", timeout=25,
    )
    key.chmod(0o600)
    cert.chmod(0o644)
    return {"certificate": str(cert), "key": str(key)}


def unit_value(service, field):
    return checked_command(["systemctl", "show", f"--property={field}", "--value", service],
                           "inspect native unit").decode().strip()


def assert_permissions():
    user = pwd.getpwnam("nbha-traefik")
    pid = int(unit_value(EDGE, "MainPID"))
    if user.pw_uid == 0 or pid <= 1 or unit_value(EDGE, "User") != user.pw_name:
        raise LabError("native edge does not have its dedicated unprivileged process identity")
    identity = next(line.split()[1:3] for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                    if line.startswith("Uid:"))
    if identity != [str(user.pw_uid)] * 2:
        raise LabError("effective edge identity is not the configured nonroot account")
    config = WORK / "install/service-config"
    if stat.S_IMODE(config.stat().st_mode) != 0o711:
        raise LabError("native service configuration directory is not protected")
    for name in ("traefik.yml", "traefik.routes.yml", "traefik.tls.pem"):
        path = config / name
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o640
                or (info.st_uid, info.st_gid) != (0, user.pw_gid)):
            raise LabError("edge config or TLS bundle has unsafe permissions")
    key = config / "traefik.tls.pem"
    result = subprocess.run(["runuser", "-u", "nobody", "--", "/usr/bin/test", "-r", str(key)],
                            capture_output=True, check=False, timeout=8)
    if result.returncode != 1:
        raise LabError("an unrelated service user did not fail a direct key readability check")


def tls_get(certificate, path="/api/instance", headers=None):
    expected = ssl.PEM_cert_to_DER_cert(Path(certificate).read_text(encoding="ascii"))
    context = ssl.create_default_context(cafile=certificate)
    with socket.create_connection(("127.0.0.1", PUBLIC_PORT), timeout=6) as transport:
        with context.wrap_socket(transport, server_hostname=HOST) as channel:
            if channel.getpeercert(binary_form=True) != expected:
                raise LabError("native edge served an unexpected certificate")
            extra = "".join(f"{name}: {value}\r\n" for name, value in (headers or {}).items())
            channel.sendall(f"GET {path} HTTP/1.1\r\nHost: {HOST}:{PUBLIC_PORT}\r\n"
                            f"Connection: close\r\n{extra}\r\n".encode("ascii"))
            response = http.client.HTTPResponse(channel)
            response.begin()
            with response:
                return response.status, response.read(256)


def wait_for_edge(certificate):
    deadline = time.monotonic() + 28
    while time.monotonic() < deadline:
        try:
            status, value = tls_get(certificate)
            if status == 200 and isinstance(json.loads(value).get("setup_required"), bool):
                return
        except (OSError, http.client.HTTPException, ValueError):
            pass
        time.sleep(0.25)
    raise LabError("native edge did not serve the installed Management API with the expected TLS certificate")


def assert_strict_sni(certificate):
    context = ssl.create_default_context(cafile=certificate)
    context.check_hostname = False
    try:
        with socket.create_connection(("127.0.0.1", PUBLIC_PORT), timeout=5) as transport:
            with context.wrap_socket(transport, server_hostname="unconfigured.stage06.test"):
                raise LabError("native edge accepted an unrelated SNI")
    except ssl.SSLError:
        pass


def runtime_service(unit, ports, probe_port, probe_path):
    return {
        "unit": unit,
        "ports": [{"address": address, "port": port, "protocol": protocol} for address, port, protocol in ports],
        "readiness": {"address": "127.0.0.1", "port": probe_port, "kind": "http", "path": probe_path},
    }


def prepare_inputs(source, postgres_profile):
    inputs = WORK / "inputs"
    (inputs / "bin").mkdir(parents=True)
    for artifact in ("netbird-server", "traefik"):
        input_path = source / "bin" / artifact
        target = inputs / "bin" / artifact
        # Move the guest's private copy before the installer writes the release.
        shutil.move(input_path, target)
        os.chown(target, 0, 0)
        target.chmod(0o555)
    if digest(inputs / "bin/traefik") != TRAEFIK_SHA256:
        raise LabError("Traefik does not match the pinned guest executable")
    runtime = write_json("runtime.json", {"schema": 1, "readiness_timeout_seconds": 35, "services": [
        runtime_service(APP, [
            ("127.0.0.1", APP_PORT, "tcp"), ("127.0.0.1", HEALTH_PORT, "tcp"),
            ("::", METRICS_PORT, "tcp"), ("::", STUN_PORT, "udp"),
        ], APP_PORT, "/api/instance"),
        runtime_service(EDGE, [
            ("127.0.0.1", PUBLIC_PORT, "tcp"), ("127.0.0.1", PROBE_PORT, "tcp"),
        ], PROBE_PORT, "/ping"),
    ]})
    config = write_json("install.json", {
        "schema": 1, "install_root": str(WORK / "install"), "artifact_dir": str(inputs),
        "release": "0.85.1-ha.edge",
        "runtime": str(runtime), "postgresql": str(postgres_profile),
        "payloads": {f"bin/{name}": {
            "path": f"bin/{name}", "mode": "executable", "sha256": digest(inputs / "bin" / name),
        } for name in ("netbird-server", "traefik")},
    })
    signal = secrets.token_urlsafe(32)
    encryption = base64.b64encode(secrets.token_bytes(32)).decode()
    base = f"http://127.0.0.1:{APP_PORT}"
    management = write_json("management.json", {"server": {
        "listenAddress": f"127.0.0.1:{APP_PORT}", "healthcheckAddress": f"127.0.0.1:{HEALTH_PORT}",
        "metricsPort": METRICS_PORT, "stunPorts": [STUN_PORT], "exposedAddress": base,
        "dataDir": str(WORK / "install/service-state/netbird"), "disableAnonymousMetrics": True,
        "disableGeoliteUpdate": True, "logFile": "console", "logLevel": "warn",
        "store": {"engine": "sqlite", "encryptionKey": encryption},
        "authSecret": signal, "auth": {"issuer": base + "/oauth2", "dashboardRedirectURIs": [base + "/nb-auth"]},
    }})
    return config, management, (signal, encryption)


def prepare_profile(management, postgres_profile, tls):
    return {
        "schema": 1, "install_root": str(WORK / "install"), "services": {"netbird": str(management)},
        "postgresql": str(postgres_profile),
        "edge": {
            "hostname": HOST, "listen": {"address": "127.0.0.1", "port": PUBLIC_PORT},
            "readiness_port": PROBE_PORT, "tls": tls, "combined": [f"127.0.0.1:{APP_PORT}"],
            "signal_ha": False, "access_log": True,
        },
    }


def seed_geo(source):
    directory = WORK / "install/service-state/netbird"
    owner = directory.stat()
    for filename, checksum in GEO_FIXTURES.items():
        staged = source / "geo" / filename
        if digest(staged) != checksum:
            raise LabError("the staged Management geolocation fixture failed digest validation")
        target = directory / filename
        shutil.copy2(staged, target)
        os.chown(target, owner.st_uid, owner.st_gid)
        target.chmod(0o600)


def assert_logs(certificate, markers):
    marker = secrets.token_hex(20)
    status, _ = tls_get(certificate, f"/api/instance?credential={marker}", {
        "Authorization": f"Bearer {marker}", "Cookie": f"session={marker}", "X-Real-IP": "192.0.2.22",
    })
    if status != 200:
        raise LabError("synthetic logging probe did not reach the live edge route")
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        combined = checked_command(
            ["journalctl", "-b", "-u", EDGE, "-u", APP, "--no-pager", "-o", "cat"],
            "read disposable edge and server journals", timeout=10,
        ).decode(errors="replace")
        if any(value in combined for value in (marker, *markers, "BEGIN PRIVATE KEY")):
            raise LabError("synthetic secret appeared in the native service journal")
        records = []
        for row in combined.splitlines():
            try:
                value = json.loads(row)
            except ValueError:
                continue
            if isinstance(value, dict) and "RouterName" in value:
                records.append(value)
        if records:
            if any(record.keys() - LOG_FIELDS - LOG_ENVELOPE or record.get("msg", "").strip()
                   for record in records):
                raise LabError("Traefik logged a field outside the explicit access allowlist")
            return
        time.sleep(0.25)
    raise LabError("Traefik emitted no access records for the controlled request")


def qualify(source):
    if WORK.exists() or any((UNITS / unit).exists() for unit in (APP, EDGE)):
        raise LabError("installer and rotation require a fresh disposable QEMU guest")
    WORK.mkdir(mode=0o751)
    WORK.chmod(0o751)
    with preinstalled_postgres(WORK, source) as postgres:
        qualify_edge(source, postgres.profile)


def qualify_edge(source, postgres_profile):
    config, management, secret_markers = prepare_inputs(source, postgres_profile)
    original = make_certificate("first")
    next_pair = make_certificate("second")
    profile = prepare_profile(management, postgres_profile, original)
    first_profile = write_json("first-profile.json", profile)
    bad_name = {**profile, "edge": {**profile["edge"], "hostname": "bad`name.stage06.test"}}
    bad_backend = {**profile, "edge": {**profile["edge"], "combined": ["8.8.8.8:443"]}}
    bad_pair = {**profile, "edge": {**profile["edge"], "tls": {**original, "key": next_pair["key"]}}}
    install_tool(source, "install.py", "--config", config, "prepare")
    for name, value, expected in (
        ("malformed-host", bad_name, b"exact lowercase DNS name"),
        ("public-backend", bad_backend, b"IP literal"),
        ("mismatched-key", bad_pair, b"matching unencrypted PEM pair"),
    ):
        invalid = write_json(f"{name}.json", value)
        install_tool(source, "services.py", "--profile", invalid, "check", expected)
    key = Path(original["key"])
    key.chmod(0o644)
    install_tool(source, "services.py", "--profile", first_profile, "check", b"protected root-owned regular file")
    key.chmod(0o600)
    emit("stage06_edge_bad_input_refusal", "PASS", malformed_rule=True, external_backend=True, bad_tls_pair=True)

    install_tool(source, "services.py", "--profile", first_profile, "check")
    install_tool(source, "services.py", "--profile", first_profile, "prepare")
    seed_geo(source)
    install_tool(source, "install.py", "--config", config, "activate")
    wait_for_edge(original["certificate"])
    assert_permissions()
    assert_strict_sni(original["certificate"])
    if tls_get(original["certificate"], "/ping")[0] != 404:
        raise LabError("Traefik internal readiness unexpectedly answered on the public edge")
    assert_logs(original["certificate"], secret_markers)
    emit("stage06_edge_install_readiness_permissions_and_log_allowlist", "PASS", traefik="3.8.2")

    rotated = write_json("rotated-profile.json", prepare_profile(management, postgres_profile, next_pair))
    install_tool(source, "services.py", "--profile", rotated, "prepare", b"would change")
    wait_for_edge(original["certificate"])
    checked_command(["systemctl", "stop", EDGE], "stop the edge for certificate rotation", timeout=35)
    install_tool(source, "services.py", "--profile", rotated, "check")
    install_tool(source, "services.py", "--profile", rotated, "prepare")
    install_tool(source, "install.py", "--config", config, "activate")
    wait_for_edge(next_pair["certificate"])
    assert_permissions()
    emit("stage06_edge_certificate_rotation_active_guard", "PASS")

    checked_command(["systemctl", "enable", APP, EDGE], "enable provisioned units for QEMU reboot", timeout=20)
    store_private(WORK / "boot-id", Path("/proc/sys/kernel/random/boot_id").read_text())


def after_reboot():
    old = (WORK / "boot-id").read_text()
    if old == Path("/proc/sys/kernel/random/boot_id").read_text():
        raise LabError("verification did not cross a guest kernel reboot")
    wait_for_edge(str(WORK / "second.crt"))
    assert_permissions()
    for unit in (APP, EDGE):
        if unit_value(unit, "ActiveState") != "active":
            raise LabError("an installed native service did not return after reboot")
    emit("stage06_edge_protected_certificate_and_services_after_guest_reboot", "PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare-and-rotate", "after-reboot"))
    options = parser.parse_args()
    try:
        require_guest()
        if options.action == "prepare-and-rotate":
            qualify(Path.cwd())
        else:
            after_reboot()
        return 0
    except (LabError, OSError, subprocess.SubprocessError) as exc:
        emit("stage06_edge_installer", "FAIL", reason=str(exc) if isinstance(exc, LabError) else type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
