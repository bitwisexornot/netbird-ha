# tests/integration/guest/json_socket.py | rev 1.0.1
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Verify the v0.85.1 daemon HTTP/JSON gateway inside a QEMU guest."""

import argparse
import json
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from stage01 import LabError, client_state_directory, emit, ready, require_guest, running


def local_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def status(args):
    try:
        result = subprocess.run(
            ["curl", "--silent", "--noproxy", "*", "--max-time", "2", "--max-filesize", "65536",
             "--write-out", "\n%{http_code}", "-H", "Content-Type: application/json", "--data", "{}", *args],
            timeout=3, capture_output=True, check=False,
        )
    except subprocess.TimeoutExpired:
        return {"probe": "transport_timeout"}
    evidence = {"curl_exit_code": result.returncode}
    if result.returncode:
        return evidence

    body, _, code = result.stdout.rpartition(b"\n")
    if len(code) == 3 and code.isdigit():
        evidence["http_status"] = int(code)
    try:
        response = json.loads(body)
    except (UnicodeError, ValueError):
        return evidence | {"response_kind": "invalid_json"}
    if not isinstance(response, dict):
        return evidence | {"response_kind": "unexpected_json_type"}

    code = response.get("code")
    if type(code) is int:
        evidence["grpc_status"] = code
    evidence["identity_denied"] = response.get("message") == (
        "caller identity could not be verified on the daemon control channel"
    )
    evidence["status_present"] = isinstance(response.get("status"), str) and bool(response["status"])
    evidence["daemon_version_present"] = isinstance(response.get("daemonVersion"), str) and bool(response["daemonVersion"])
    return evidence


def verify(transport, request, process, log):
    evidence = {}

    def probe():
        nonlocal evidence
        evidence = status(request)
        http_status = evidence.get("http_status", 0)
        return http_status and http_status not in (502, 503, 504)

    name = f"json_gateway_{transport}"
    try:
        ready(f"{transport} JSON gateway", 20, probe, process, log)
    except LabError as exc:
        emit(name, "FAIL", reason=str(exc), **evidence)
        return False

    if transport == "tcp":
        # TCP cannot identify the caller to the daemon. Even Status is denied.
        expected = (evidence.get("http_status") == 403 and evidence.get("grpc_status") == 7
                    and evidence.get("identity_denied"))
    else:
        expected = (evidence.get("http_status") == 200 and evidence.get("status_present")
                    and evidence.get("daemon_version_present"))
    emit(name, "PASS" if expected else "FAIL", **evidence)
    return bool(expected)


def run(binary, mode):
    modes = ("tcp", "unix") if mode == "both" else (mode,)
    endpoint = "/daemon.DaemonService/Status"
    passed = True
    with tempfile.TemporaryDirectory(prefix="nb-json-gateway-", dir="/run") as directory:
        root = Path(directory)
        with client_state_directory(root):
            for transport in modes:
                current = root / transport
                current.mkdir(mode=0o700)
                if transport == "tcp":
                    address = f"127.0.0.1:{local_port()}"
                    json_socket = f"tcp://{address}"
                    request = [f"http://{address}{endpoint}"]
                else:
                    path = current / "gateway.sock"
                    json_socket = f"unix://{path}"
                    request = ["--unix-socket", str(path), f"http://unix{endpoint}"]
                command = [
                    str(binary), "--log-file", "console",
                    "--daemon-addr", f"unix://{current}/agent.sock",
                    "service", "run", "--config", str(current / "config.json"),
                    "--enable-json-socket", "--json-socket", json_socket,
                ]
                log = current / "daemon.log"
                with running(command, log) as process:
                    passed = verify(transport, request, process, log) and passed
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--mode", choices=("tcp", "unix", "both"), default="both")
    options = parser.parse_args()
    try:
        require_guest()
        return int(not run(options.binary.resolve(strict=True), options.mode))
    except (OSError, ValueError, LabError, subprocess.SubprocessError) as exc:
        emit("json_gateway", "FAIL", reason=str(exc) if isinstance(exc, LabError) else type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
