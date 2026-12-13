# stage06_standalone.py|tests/integration/guest/stage06_standalone.py|rev 0.85.1
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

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
    for label in ("management_h2_and_legacy_port", "signal_stream_and_legacy_port", "relay_websocket_upgrade"):
        if f"--- PASS: TestStage06StandaloneEdge/{label} " not in result.stdout:
            raise LabError(f"standalone protocol assertion failed ({label})")
        emit("standalone_" + label, "PASS")
    if result.returncode != 0:
        raise LabError(f"standalone protocol probe exited with {result.returncode}")


def qualify(settings):
    source = settings.resolve().parent
    credentials = source / "credentials"
    configure_ca({"credentials": credentials, "left": "127.0.0.1"})
    artifacts = load_artifacts(settings)
    require_free_ports(artifacts)
    identity = pwd.getpwnam("nobody")
    unprivileged = ["runuser", "-u", identity.pw_name, "--"]
    required = (PORT, 10000, 33073, *range(18169, 18178))
    if any(connectable("127.0.0.1", port) for port in required) or connectable("127.0.0.2", PORT):
        raise LabError("standalone fixture ports are unavailable")
    with tempfile.TemporaryDirectory(prefix="nbha06-standalone-", dir="/var/lib") as work_dir, ExitStack() as stack:
        work = Path(work_dir)
        work.chmod(0o755)
        redis = stack.enter_context(redis_store(work, artifacts, identity, unprivileged))
        postgres = stack.enter_context(postgres_store(work, artifacts, identity, unprivileged, ready_seconds=40))
        config, _, _ = configure(work, source, provision_databases(work, unprivileged, postgres), redis)
        effective = json.loads(config.read_text())
        effective["ListenAddress"] = MANAGEMENT
        effective["ReverseProxy"] = {"TrustedPeers": ["127.0.0.1/32"], "TrustedHTTPProxies": ["127.0.0.1/32"]}
        effective["EmbeddedIdP"]["Issuer"] = ORIGIN + "/oauth2"
        callback = ORIGIN + "/nb-auth"
        effective["EmbeddedIdP"]["DashboardRedirectURIs"] = [callback]
        config.write_text(json.dumps(effective))

        management = local_file(source, "bin/netbird-management")
        log = work / "management.log"
        process = stack.enter_context(running([
            str(management), "management", "--config", str(config), "--datadir", str(work / "management-data"),
            "--metrics-port", "18169", "--disable-anonymous-metrics", "--disable-geolite-update=true",
            "--single-account-mode-domain", "netbird.selfhosted", "--log-file", "console",
        ], log))
        ready("standalone Management h2c", 45, lambda: connectable("127.0.0.2", PORT), process, log)
        if not connectable("127.0.0.2", 33073) or connectable("127.0.0.1", PORT) or connectable("127.0.0.1", 33073):
            raise LabError("Management primary or legacy listener escaped its configured bind address")
        emit("standalone_private_primary_and_compatibility_bind", "PASS")

        signal = local_file(source, "bin/netbird-signal")
        log = work / "signal.log"
        process = stack.enter_context(running([
            str(signal), "run", "--port", "18170", "--metrics-port", "18174", "--log-file", "console",
        ], log))
        signal_http = GuestHTTP("http://" + SIGNAL)
        ready("standalone Signal health", 30, lambda: signal_http.call("/health/signal")[0] == 204, process, log)

        relay = local_file(source, "bin/netbird-relay")
        relay_secret = secrets.token_urlsafe(32)
        auth_file = work / "relay-secret"
        store_private(auth_file, relay_secret + "\n")
        relay_log = work / "relay.log"
        process = stack.enter_context(running([
            str(relay), "--listen-address", RELAY, "--exposed-address", "rels://" + TLS_TARGET,
            "--health-listen-address", f"127.0.0.1:{RELAY_HEALTH}", "--metrics-port", "18173",
            "--trusted-proxies", "127.0.0.1/32", "--auth-secret-file", str(auth_file), "--log-file", "console",
        ], relay_log))
        relay_http = GuestHTTP(f"http://127.0.0.1:{RELAY_HEALTH}")
        ready("Relay readiness before edge launch", 25, lambda: relay_http.call("/ready")[0] == 200, process, relay_log)
        emit("standalone_relay_ready_before_public_route", "PASS")

        process, log = start_edge(stack, work, source, credentials, identity)
        outside = TLSHTTP(ORIGIN)

        def discovery():
            response = outside.json("/oauth2/.well-known/openid-configuration", "TLS OIDC discovery")
            return response if response.get("issuer") == ORIGIN + "/oauth2" else None

        issuer = ready("standalone HTTPS OIDC discovery", 35, discovery, process, log)
        bootstrap_owner(outside, issuer, callback, "stage06-standalone")
        emit("standalone_https_oidc_and_account_operations", "PASS")
        test_protocols(source, credentials)
        if relay_secret.encode() in relay_log.read_bytes():
            raise LabError("Relay logged the protected credential")
        emit("standalone_relay_credential_absent_from_log", "PASS")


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
    raise SystemExit(main())
