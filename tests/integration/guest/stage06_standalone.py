# stage06_standalone.py|tests/integration/guest/stage06_standalone.py|rev 0.85.1

"""Verify a native HTTPS edge with separate Management, Signal and Relay."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import pwd
import secrets
import socket
import subprocess
import sys
import tempfile

from native_stores import load_artifacts, postgres_store, redis_store, require_free_ports
from stage01 import GuestHTTP, LabError, bootstrap_owner, emit, ready, require_guest, running, store_private
from stage05_standalone import PORT, configure, provision_databases
from stage06_edge import HOSTNAME, TLSHTTP, configure_ca
from version_probe import local_file


MANAGEMENT = f"127.0.0.2:{PORT}"
SIGNAL = "127.0.0.1:18170"
RELAY = "127.0.0.1:18171"
RELAY_HEALTH = 18172
TLS_PORT = 18175
EDGE_READY = 18176
TLS_TARGET = f"{HOSTNAME}:{TLS_PORT}"
ORIGIN = f"https://{TLS_TARGET}"


def connectable(host, port):
    try:
        with socket.create_connection((host, port), timeout=1):
            return True
    except OSError:
        return False


def start_edge(stack, work, source, credentials, identity):
    sys.path.insert(0, str(source / "native"))
    from edge import STATIC_FILE, TLS_FILE, render_config

    directory = work / "edge"
    directory.mkdir(mode=0o700)
    os.chown(directory, identity.pw_uid, identity.pw_gid)
    cert, key = (credentials / "pki/edge.crt", credentials / "pki/edge.key")
    profile = {
        "hostname": HOSTNAME, "listen": {"address": "127.0.0.1", "port": TLS_PORT},
        "readiness_port": EDGE_READY, "tls": {"certificate": str(cert), "key": str(key)},
        "standalone": {"management": [MANAGEMENT], "signal": [SIGNAL], "relay": RELAY},
        "relay_readiness_port": RELAY_HEALTH, "signal_ha": False,
    }
    files = render_config(profile, directory)
    files[TLS_FILE] = cert.read_bytes().rstrip() + b"\n" + key.read_bytes().rstrip() + b"\n"
    for name, content in files.items():
        path = directory / name
        store_private(path, content.decode("ascii"))
        os.chown(path, identity.pw_uid, identity.pw_gid)
    binary = work / "traefik"
    os.link(local_file(source, "bin/traefik"), binary)
    binary.chmod(0o755)
    log = work / "traefik.log"
    process = stack.enter_context(running([
        "runuser", "-u", identity.pw_name, "--", str(binary), "--configFile", str(directory / STATIC_FILE),
    ], log))
    local = GuestHTTP(f"http://127.0.0.1:{EDGE_READY}")
    ready("loopback Traefik liveness", 25, lambda: local.call("/ping")[0] == 200, process, log)
    return process, log


def test_protocols(source, credentials):
    probe = local_file(source, "bin/stage06-standalone.test")
    result = subprocess.run([
        str(probe), "-test.v", "-test.timeout=45s", "-edge", TLS_TARGET, "-ca", str(credentials / "pki/ca.crt"),
    ], capture_output=True, text=True, timeout=50, check=False)
    for label in ("management_h2_and_legacy_port", "signal_stream_without_secondary_port", "relay_websocket_upgrade"):
        if f"--- PASS: TestStage06StandaloneEdge/{label} " not in result.stdout:
            raise LabError(f"standalone protocol assertion failed ({label})")
        emit("standalone_" + label, "PASS")
    if result.returncode != 0:
        raise LabError(f"standalone protocol probe exited with {result.returncode}")


def qualify(settings):
    raise LabError("pre-cutover identity scenario retired; use the revision acceptance fixtures")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    options = parser.parse_args()
    try:
        require_guest()
        qualify(options.config)
    except LabError as error:
        emit("stage06_standalone", "FAIL", reason=str(error))
        return 1
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        emit("stage06_standalone", "FAIL", reason=type(error).__name__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit("This pre-cutover identity suite is retired. Use the revision acceptance fixtures.")
