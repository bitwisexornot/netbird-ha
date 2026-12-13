# stage03_transport.py|tests/integration/guest/stage03_transport.py|rev 0.1.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Qualify the pinned Go transports against the real Combined and Redis daemons."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import tempfile

from stage01 import (
    GEO_FIXTURES, GuestHTTP, LabError, bootstrap_owner, checked_command,
    create_setup_key, emit, enroll_client, ready, require_guest, require_tun,
    running, store_private,
)


BINARIES = ("client", "client_stage02", "server", "redis_server", "probe")
PORTS = ("management_port", "health_port", "metrics_port", "stun_port", "redis_port", "redis_tls_port")
LOOPBACK = "127.0.0.1"


def load_settings(path):
    config = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict) or config.keys() != set(BINARIES) | set(PORTS):
        raise LabError("transport configuration must provide five staged executables and six ports")
    ports = [config[field] for field in PORTS]
    if any(type(port) is not int or not 1024 <= port <= 65535 for port in ports) or len(set(ports)) != len(ports):
        raise LabError("transport configuration needs distinct unprivileged ports")
    parent = path.resolve().parent
    for field in BINARIES:
        relative = config[field]
        if not isinstance(relative, str) or not relative:
            raise LabError(f"missing staged executable path for {field}")
        binary = (parent / relative).resolve()
        if not binary.is_relative_to(parent) or not binary.is_file() or not os.access(binary, os.X_OK):
            raise LabError(f"invalid staged executable for {field}")
        config[field] = str(binary)
    return config


def prepare_geo(root, destination):
    for name, expected in GEO_FIXTURES.items():
        source = root / "geo" / name
        if not source.is_file():
            raise LabError(f"missing staged geolocation fixture {name}")
        with source.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                raise LabError(f"staged geolocation fixture {name} failed checksum verification")
        shutil.copyfile(source, destination / name)


def create_certificate(work):
    certificate = work / "redis.crt"
    key = work / "redis.pem"
    checked_command([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-sha256",
        "-days", "1", "-subj", f"/CN={LOOPBACK}",
        "-addext", f"subjectAltName=IP:{LOOPBACK}", "-keyout", str(key),
        "-out", str(certificate),
    ], "generate private Redis TLS certificate", timeout=12)
    return certificate, key


def socket_ready(port):
    with socket.create_connection((LOOPBACK, port), timeout=1):
        return True


@contextmanager
def redis_server(work, settings):
    certificate, tls_key = create_certificate(work)
    app_password, probe_password = secrets.token_hex(24), secrets.token_hex(24)
    acl = work / "redis.acl"
    store_private(acl,
                  "user default off\n"
                  f"user stage03-app on >{app_password} ~* +@all -@dangerous\n"
                  f"user stage03-probe on >{probe_password} ~nb-stage03:* "
                  "+@connection +get +set +getdel +del +pttl +info +client|list\n")
    app_url = work / "app-redis-url"
    probe_credential = work / "probe-redis-password"
    store_private(app_url, f"redis://stage03-app:{app_password}@{LOOPBACK}:{settings['redis_port']}/0\n")
    store_private(probe_credential, probe_password)
    config = work / "redis.conf"
    store_private(config, "\n".join((
        f"bind {LOOPBACK}", f"port {settings['redis_port']}",
        f"tls-port {settings['redis_tls_port']}", f"tls-cert-file {certificate}",
        f"tls-key-file {tls_key}", f"tls-ca-cert-file {certificate}",
        "tls-auth-clients no", f"aclfile {acl}",
        f"dir {work}", 'save ""', "appendonly no", "daemonize no", "protected-mode yes", ""
    )))
    log = work / "redis.log"
    with running([settings["redis_server"], str(config)], log) as server:
        for field in ("redis_port", "redis_tls_port"):
            ready("native Redis " + field, 15, lambda: socket_ready(settings[field]), server, log)
        yield app_url, probe_credential, certificate
    if server.returncode is None:
        raise LabError("Redis did not stop during fixture cleanup")


@contextmanager
def combined_server(work, root, settings, redis_url):
    data = work / "server-data"
    data.mkdir(mode=0o700)
    prepare_geo(root, data)
    signing_key = work / "peer-signing.pem"
    checked_command(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(signing_key)],
                    "generate private peer credentials", timeout=8)
    address = f"{LOOPBACK}:{settings['management_port']}"
    base = f"http://{address}"
    callback = base + "/nb-auth"
    config = work / "server.yml"
    store_private(config, json.dumps({"server": {
        "listenAddress": address, "exposedAddress": base,
        "healthcheckAddress": f"{LOOPBACK}:{settings['health_port']}",
        "metricsPort": settings["metrics_port"], "stunPorts": [settings["stun_port"]],
        "logFile": "console", "logLevel": "warn", "authSecret": secrets.token_urlsafe(32),
        "dataDir": str(data), "disableAnonymousMetrics": True, "disableGeoliteUpdate": True,
        "cacheRedisURLFile": str(redis_url),
        "peerAuth": {"signingKeyFile": str(signing_key), "hostnames": [LOOPBACK], "checkTime": True},
        "store": {"engine": "sqlite", "encryptionKey": base64.b64encode(secrets.token_bytes(32)).decode()},
        "auth": {"issuer": base + "/oauth2", "dashboardRedirectURIs": [callback]},
    }}))
    log = work / "server.log"
    with running([settings["server"], "--config", str(config)], log) as server:
        http = GuestHTTP(base)
        ready("Stage 03 Combined API", 45,
              lambda: http.json("/api/instance", "instance status").get("setup_required") is True,
              server, log)
        discovery = http.json("/oauth2/.well-known/openid-configuration", "OIDC discovery")
        if discovery.get("issuer") != base + "/oauth2":
            raise LabError("Combined reported a different OIDC issuer")
        emit("stage03_combined_and_oidc_ready", "PASS")
        yield address, http, discovery, callback
    if server.returncode is None:
        raise LabError("Combined did not stop during fixture cleanup")


def probe_transports(work, settings, address, setup_key, redis_password, certificate):
    key_file = work / "probe-setup-key"
    store_private(key_file, setup_key)
    fixture = work / "probe.json"
    store_private(fixture, json.dumps({
        "management_address": address, "setup_key_file": str(key_file),
        "redis_address": f"{LOOPBACK}:{settings['redis_port']}",
        "redis_tls_address": f"{LOOPBACK}:{settings['redis_tls_port']}",
        "redis_password_file": str(redis_password), "redis_ca_file": str(certificate),
    }))
    try:
        result = subprocess.run(
            [settings["probe"], "-test.v", "-test.timeout=70s", "-fixture", str(fixture)],
            capture_output=True, text=True, timeout=80, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise LabError("native Go transport probe exceeded its deadline") from exc
    finally:
        key_file.unlink()

    # Report only known test names and source line numbers. Raw subprocess
    # output can contain fixture credentials and must stay outside evidence.
    all_passed = True
    for test, case, details in (
        ("TestCombinedTransport", "grpc_http2_mux_and_authenticated_streams",
         {"grpc_go": "1.86.0", "http1_rest": True, "http2_preface": True,
          "management_cancel": True, "signal_bound_auth": True}),
        ("TestRedisCacheTransport", "native_redis_acl_tls_and_cache",
         {"go_redis": "9.24.1", "redis": "8.12.2", "production_cache_connection": True,
          "acl_denial": True, "verified_tls": True, "one_time_consumption": True}),
    ):
        passed = re.search(rf"^--- PASS: {test} \(", result.stdout, re.MULTILINE)
        all_passed = all_passed and passed is not None
        emit(case, "PASS" if passed else "FAIL", **(details if passed else {}))
    if result.returncode or not all_passed:
        lines = sorted(set(re.findall(r"transport_test\.go:\d+", result.stdout + result.stderr)))
        locations = ", ".join(lines) if lines else "no assertion location"
        raise LabError(f"native Go transport probe exited {result.returncode} ({locations})")


def qualify(work, config_path, settings):
    require_tun()
    with redis_server(work, settings) as (redis_url, redis_password, certificate):
        with combined_server(work, config_path.parent, settings, redis_url) as (
            address, http, discovery, callback,
        ):
            _, _, _, token = bootstrap_owner(http, discovery, callback, "stage03")
            probe_transports(work, settings, address, create_setup_key(http, token, "stage03-wire"),
                             redis_password, certificate)
            for variant, field in (("stage02", "client_stage02"), ("stage03", "client")):
                peer = f"{variant}-client"
                state = work / peer
                state.mkdir(mode=0o700)
                enroll_client(state, settings[field], http.base, create_setup_key(http, token, peer), token, http,
                              scenario=f"{variant}_client_to_stage03_server", hostname=peer)
    emit("stage03_services_cleanup", "PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    try:
        require_guest()
        previous = os.umask(0o077)
        try:
            config = args.config.resolve(strict=True)
            with tempfile.TemporaryDirectory(prefix="nb-stage03-", dir="/run") as folder:
                qualify(Path(folder), config, load_settings(config))
        finally:
            os.umask(previous)
    except (OSError, ValueError, LabError) as exc:
        emit("stage03_transport", "FAIL", reason=str(exc))
        return 1
    emit("stage03_transport", "PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
