# revision_acceptance.py|tests/integration/guest/revision_acceptance.py|rev 1.0.0

"""Exercise the shipped installer and Combined service against an enrolled test issuer."""

import argparse
import base64
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import subprocess
import tempfile
import time
from types import SimpleNamespace
import uuid

from remote_postgresql import sql
from revision_issuer import PROFILE, Signer, publisher
from revision_migration import DATABASE, OWNER
from revision_postgresql import HOST, STORES, WORK
from revision_transition import exercise_cutover
from stage01 import LabError, checked_command, emit, require_guest, store_private
from stage03 import FIRST, InstallerFixture, digest
from stage03_lifecycle import (
    APP, MANAGEMENT_PORT, REDIS, REDIS_PORT, assert_unprivileged, refuse_occupied_port,
    require_healthy, require_root, seed_geo, service_control, test_units, unit_stat,
)


def management(method, path, expected, token=None):
    conn = HTTPConnection("127.0.0.1", MANAGEMENT_PORT, timeout=12)
    headers = {"Authorization": "Bearer " + token} if token else {}
    try:
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        body = response.read(65537)
        if response.status not in expected or len(body) > 65536:
            raise LabError(f"unexpected response to {method} {path}, status {response.status}")
        if response.getheader("Location") or response.getheader("Set-Cookie") or (token and token.encode() in body):
            raise LabError("unexpected redirect, cookie or credential reflection")
        return body
    finally:
        conn.close()


def test_http(signer):
    management("GET", "/api/health/management", {204})
    if not signer.published.is_set():
        raise LabError("Combined did not contact the TLS publisher")
    current = "/api/users/current"
    management("GET", current, {401, 403})
    dashboard = signer.token()
    owner = json.loads(management("GET", current, {200}, dashboard))
    if owner.get("id") != OWNER or owner.get("role") != "owner":
        raise LabError("Dashboard bearer did not resolve to the approved owner")
    management("GET", "/api/instance/version", {200}, dashboard)
    management("GET", "/api/instance/version", {401, 403})
    cases = [
        signer.token(aud="netbird-cli"), signer.token(aud="subscriber"), signer.token(aud=["netbird-dashboard"]),
        signer.token(sub=str(uuid.uuid4())), signer.token(iss="https://other.example"), Signer().token(),
        signer.token(groups=[1]), signer.token(iat=1, exp=901), "nbp_invalid",
    ]
    for bad in cases:
        management("GET", current, {401, 403}, bad)
    emit("revision_dashboard_binding", "PASS", owner=True, tls_publisher=True, denied_assertions=len(cases))
    retired = [
        ("GET", "/api/instance"), ("POST", "/api/instance/setup"), ("GET", "/oauth2/auth"),
        ("GET", "/oauth2/.well-known/openid-configuration"), ("GET", "/mcp"), ("POST", "/api/mcp"),
    ]
    for method, path in retired:
        management(method, path, {404, 405}, dashboard)
    emit("revision_retired_routes", "PASS", disabled=len(retired))


def test_live_withdrawal(signer):
    bearer = signer.token()
    path = "/api/users/current"
    management("GET", path, {200}, bearer)
    # This changes only the synthetic binding in the disposable guest.
    try:
        sql(DATABASE, "UPDATE authority_bindings SET disabled=true WHERE user_id='owner-test'")
        management("GET", path, {401, 403}, bearer)
    finally:
        sql(DATABASE, "UPDATE authority_bindings SET disabled=false WHERE user_id='owner-test'")
    management("GET", path, {401, 403}, bearer)
    # The local block fences every assertion issued through its UTC second.
    # Synthetic tokens use a one-second clock allowance.
    time.sleep(3)
    management("GET", path, {200}, signer.token())
    emit("revision_local_withdrawal", "PASS", still_signed_bearer_denied=True, old_session_not_restored=True)


def test_peer(signer, probe):
    now = int(time.time())
    first = WORK / "first.jwt"
    second = WORK / "second.jwt"
    store_private(first, signer.token(aud="netbird-cli", iat=now - 30, exp=now + 870))
    try:
        store_private(second, signer.token(aud="netbird-cli", iat=now - 5, exp=now + 895))
        try:
            command = [str(probe.resolve(strict=True)), "-address", f"127.0.0.1:{MANAGEMENT_PORT}",
                       "-first", str(first), "-second", str(second)]
            result = subprocess.run(command, timeout=240, capture_output=True, check=False)
            observed = set()
            for line in result.stdout.splitlines():
                record = json.loads(line)
                if record.get("case") == "peer_management_stream_close":
                    elapsed = record.get("milliseconds")
                    if type(elapsed) is not int or not 0 <= elapsed <= 240000:
                        raise LabError("invalid peer stream closure measurement")
                    emit("peer_management_stream_close", "PASS", milliseconds=elapsed)
                    continue
                if (not re.fullmatch("peer_[a-z0-9_]+", record["case"])
                        or record["result"] not in ("PASS", "FAIL")
                        or not re.fullmatch("[A-Za-z]+", record["status"])):
                    raise LabError("unrecognized peer probe result")
                emit(record["case"], record["result"], rpc_status=record["status"])
                if record["result"] == "PASS":
                    observed.add(record["case"])
            if result.returncode or not {"peer_register", "peer_extension", "peer_sync", "peer_logout",
                                         "peer_stream_closed", "peer_withdrawn_sync"} <= observed:
                raise LabError(f"gRPC peer probe failed with exit {result.returncode}")
        finally:
            second.unlink()
    finally:
        first.unlink()
    emit("revision_peer_rpc", "PASS", transport="sealed-loopback", sha256=digest(probe))


def profiles(fixture):
    work = fixture.work
    service = work / "management.yml"
    redis = work / "redis.conf"
    runtime = work / "runtime.json"
    profile = work / "services.json"
    store_private(service, json.dumps({"server": {
        "listenAddress": f"127.0.0.1:{MANAGEMENT_PORT}", "exposedAddress": f"http://127.0.0.1:{MANAGEMENT_PORT}",
        "healthcheckAddress": "127.0.0.1:19000", "metricsPort": 19090, "stunPorts": [13478],
        "logFile": "console", "logLevel": "warn", "authSecret": secrets.token_urlsafe(32),
        "dataDir": str(fixture.root / "service-state/netbird"),
        "disableAnonymousMetrics": True, "disableGeoliteUpdate": True,
        "store": {"engine": "postgres", "encryptionKey": base64.b64encode(secrets.token_bytes(32)).decode()},
        "activityStore": {"engine": "postgres"}, "identity": PROFILE,
        "managementHAConfigFile": str(work / "management-ha.yml"),
    }}))
    password = secrets.token_hex(32)
    store_private(redis, f"bind 127.0.0.1\nport {REDIS_PORT}\nprotected-mode yes\n"
                  f"user default off\nuser lab on >{password} ~* &* +@all\n"
                  "appendonly yes\nappendfsync always\nmaxmemory-policy noeviction\ndaemonize no\n")
    store_private(profile, json.dumps({
        "schema": 1, "install_root": str(fixture.root), "postgresql": str(fixture.postgres.profile),
        "services": {"netbird": str(service), "redis": str(redis)},
    }))
    settings = json.loads((fixture.scripts / "runtime.example.json").read_text())
    settings["readiness_timeout_seconds"] = 90
    endpoint = {"address": "127.0.0.1", "port": REDIS_PORT}
    settings["services"].insert(0, {"unit": REDIS, "ports": [{**endpoint, "protocol": "tcp"}],
                                    "readiness": {**endpoint, "kind": "tcp"}})
    store_private(runtime, json.dumps(settings))
    service_control(fixture, profile, "prepare")
    account = pwd.getpwnam("nbha-server")

    def grant(name, value):
        target = work / name
        store_private(target, value)
        os.chown(target, account.pw_uid, account.pw_gid)
        target.chmod(0o400)
        return str(target)

    grant("management-ha.yml", json.dumps({
        "clusterID": "fixture",
        "postgresDSNFile": grant("primary.dsn", (WORK / "management.dsn").read_text()),
        "eventPostgresDSNFile": grant("activity.dsn", (WORK / "events.dsn").read_text()),
        "redisURLFile": grant("redis.url", f"redis://lab:{password}@127.0.0.1:{REDIS_PORT}/0"),
    }))
    return profile, fixture.config("activation", runtime=runtime)


def negative_tls(fixture):
    original = fixture.postgres.profile
    for case, changes in [
        ("hostname", {"host": "postgres-wrong.netbird.test"}),
        ("ca", {"sslrootcert": "/etc/ssl/certs/ca-certificates.crt"}),
    ]:
        profile = fixture.work / f"{case}.json"
        data = json.loads(original.read_text())
        data.update(changes)
        if case == "hostname":
            protected = fixture.work / "wrong-host.pgpass"
            store_private(protected, Path(data["passfile"]).read_text().replace(HOST, data["host"]))
            data["passfile"] = str(protected)
        store_private(profile, json.dumps(data))
        fixture.postgres.profile = profile
        fixture.run(fixture.config(f"verify-{case}"), "check", error=rb"could not verify PostgreSQL access")
    fixture.postgres.profile = original
    emit("revision_installer_database_trust", "PASS", wrong_ca=True, wrong_hostname=True)


def verify_loaded(fixture):
    require_root(fixture, FIRST, "installer failed to commit a stable generation")
    require_healthy((APP, REDIS))
    assert_unprivileged((APP, REDIS))
    hashes = {}
    for unit, name in [(APP, "netbird-server"), (REDIS, "redis-server")]:
        path = Path("/proc") / unit_stat(unit, "MainPID") / "exe"
        loaded = digest(path)
        if fixture.payload[f"bin/{name}"]["sha256"] != loaded:
            raise LabError("running service does not match the prepared payload")
        hashes[name] = loaded
    tls = sql("postgres", """SELECT count(DISTINCT datname), bool_and(s.ssl AND s.version='TLSv1.3')
        FROM pg_stat_activity a JOIN pg_stat_ssl s ON s.pid=a.pid
        WHERE datname IN ('netbird_management','netbird_activity') AND backend_type='client backend'""")
    if tls != f"{len(STORES)}|t":
        raise LabError("both live application pools must use TLS 1.3")
    emit("revision_loaded_services", "PASS", sha256=hashes, postgres_tls_databases=len(STORES))


def execute(config, peer_probe, transition_tool):
    postgres = SimpleNamespace(profile=WORK / "postgresql.json")
    with tempfile.TemporaryDirectory(dir=WORK, prefix="installation-") as directory:
        work = Path(directory)
        work.chmod(0o755)
        fixture = InstallerFixture(work, config, postgres)
        negative_tls(fixture)
        fixture.preflight()
        epoch = 1 + int(sql(DATABASE, "SELECT jwks_epoch FROM authority_site"))
        with publisher(epoch) as signer, test_units():
            profile, activation = profiles(fixture)
            seed_geo(fixture)
            refuse_occupied_port(fixture, activation)
            for action in ("activate", "recover", "restart"):
                if action == "restart":
                    for unit in (APP, REDIS):
                        checked_command(["systemctl", "stop", unit], "stop test service", timeout=45)
                fixture.run(activation, "activate" if action == "restart" else action, timeout=180)
                verify_loaded(fixture)
                service_control(fixture, profile, "check")
                if action == "activate":
                    test_peer(signer, peer_probe)
                test_http(signer)
                state = sql(DATABASE, "SELECT jwks_epoch,jwks_sha256 FROM authority_site")
                if state != f"{epoch}|{signer.digest}":
                    raise LabError("Management did not preserve the publication watermark")
                emit("revision_installer_lifecycle", "PASS", action=action, publication_epoch=epoch)
            test_live_withdrawal(signer)
            exercise_cutover(work, transition_tool)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--peer-probe", type=Path, required=True)
    parser.add_argument("--transition-tool", type=Path, required=True)
    args = parser.parse_args()
    require_guest()
    os.umask(0o077)
    execute(args.config, args.peer_probe, args.transition_tool)
