# stage07_upgrade.py|tests/integration/guest/stage07_upgrade.py|rev 0.1.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Rehearse PostgreSQL migration and rollback with the archived fork and real peers."""

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import traceback

import stage05_management as pg
import stage07_proxy_token as proxy
from stage01 import (GuestHTTP, LabError, authenticate, bootstrap_owner, checked_command, create_setup_key, emit, enroll_client,
                     ready, require_guest, require_tun, running)
from stage02 import peer_identity
from stage04_signal import put, stop_unit
from stage06_edge import transport_key

OLD_SERVER = "89147ae4dabda853e49d349589138917cb05fb15f56d99e22045424cd873eb70"
OLD_CLIENT = "8b2576bbcc4faabb4c56535a6668f6bd131c695e55c34c07fa3748f5fda4773f"
STAGE06_SERVER = "f97cf38efde0eae607096ff92297341094a39d8a575942b96bc1b9fe44da93ca"
PORTS = {"management_port": 19743, "health_port": 19792, "metrics_port": 19791,
         "stun_port": 19747, "pg_port": 27432, "redis_port": 27485}
INPUTS = {
    "legacy_server": "bin/netbird-server-legacy", "legacy_client": "bin/netbird-legacy",
    "combined": "bin/netbird-server", "client": "bin/netbird", "redis": "bin/redis-server",
    "rolling_server": "bin/netbird-server-stage06",
    "postgres": "packages/postgresql-17-root_17.11-1+root1.0.0_amd64.deb",
    "icu": "packages/libicu76_76.1-4_amd64.deb", "probe": "bin/stage07-proxy-probe",
}
PEERS = ("stage07-legacy-a", "stage07-legacy-b")
SAFE_ID = re.compile(r"[A-Za-z0-9_:-]{1,128}\Z")


def configuration(root, baseline):
    cfg = {"root": root, "left": "127.0.0.1", "right": "127.0.0.2", **PORTS}
    for key, path in INPUTS.items():
        if baseline and key in {"combined", "client", "rolling_server"}:
            continue
        resolved = (root / path).resolve(strict=True)
        if not resolved.is_relative_to(root) or not resolved.is_file():
            raise LabError(f"invalid staged Stage 07 artifact ({key})")
        cfg[key] = resolved
    for key, digest in (("legacy_server", OLD_SERVER), ("legacy_client", OLD_CLIENT), ("redis", pg.REDIS_SHA256)):
        pg.digest(cfg[key], digest)
    if not baseline:
        pg.digest(cfg["rolling_server"], STAGE06_SERVER)
    pg.WORK.mkdir(mode=0o711)
    pg.WORK.chmod(0o711)
    credentials = pg.WORK / "credentials"
    pg.build_inputs(credentials)
    cfg["secrets"] = json.loads((credentials / "shared.json").read_text(encoding="ascii"))
    return cfg


def start_redis(cfg):
    secret = cfg["secrets"]["redis"]
    values = (
        f"bind {cfg['left']}", f"port {cfg['redis_port']}", "protected-mode yes",
        'save ""', "appendonly no", f"user default on >{secret} ~* &* +@all",
        f"user stage05 on >{secret} ~* &* +@all", "",
    )
    private = put(pg.WORK / "migration-redis.conf", "\n".join(values))
    pg.unit(pg.REDIS_SERVICE, [cfg["redis"], private])
    pg.retry(lambda: pg.redis_ready(cfg["left"], cfg["redis_port"]), "native Redis readiness failed", seconds=25)


def write_legacy_config(cfg):
    command = pg.management_cmd({**cfg, "combined": cfg["legacy_server"]}, "left", "preflight")
    settings = json.loads(Path(command[-1]).read_text(encoding="utf-8"))
    # Use the archived fork's YAML schema for its original Signal registry.
    settings["signal"] = {"enabled": True, "logLevel": "warn", "ha": {
        "enabled": True, "redis_address": f"{cfg['left']}:{cfg['redis_port']}", "redis_password": cfg["secrets"]["redis"],
        "instance_id": "legacy-upgrade-node", "registry_key": "stage07:legacy:signal:registry",
        "channel_prefix": "stage07:legacy:signal:inbox:",
    }}
    return put(pg.WORK / "legacy-combined.yml", json.dumps(settings))


@contextlib.contextmanager
def application(cfg, binary, config, work, phase, setup_required, role="left"):
    http = GuestHTTP(pg.base(cfg, role))
    base = pg.base(cfg, "left")
    callback = base + "/nb-auth"
    log = work / f"{phase}.log"
    with running([binary, "--config", str(config)], log) as process:
        ready("PostgreSQL-backed Management", 75,
              lambda: http.json("/api/instance", "Management readiness").get("setup_required") is setup_required,
              process, log)
        discovery = http.json("/oauth2/.well-known/openid-configuration", "native Dex discovery")
        if discovery.get("issuer") != base + "/oauth2":
            raise LabError("the Management public issuer changed")
        yield http, discovery, callback


def enroll(work, cfg, http, token):
    identities = {}
    for hostname in PEERS:
        slot = work / hostname
        slot.mkdir(mode=0o700)
        key = create_setup_key(http, token, hostname)
        address, public_key = enroll_client(slot, cfg["legacy_client"], http.base, key, token, http,
                                           scenario="stage07_legacy_peer_sync", hostname=hostname)
        identities[hostname] = (address, public_key, peer_identity(http, token, address))
    if len({identity[0] for identity in identities.values()}) != len(PEERS):
        raise LabError("old fork returned duplicate peer overlay addresses")
    return identities


def create_objects(http, token, owner, peers):
    response = http.json(f"/api/users/{owner}/tokens", "create owner-scoped token",
                         {"name": "stage07-owner-scope", "expires_in": 1}, token=token)
    pat = response["plain_token"]
    if not pat or http.json("/api/users/current", "owner-scoped token", token=pat).get("id") != owner:
        raise LabError("native token did not authorize its owner")
    policy = pg.policy(http, token)
    groups = http.json("/api/groups", "legacy route distribution group", token=token)
    group = next((value["id"] for value in groups if value["name"] == "All"), None)
    if not group:
        raise LabError("legacy route distribution group was not available")
    route = http.json("/api/routes", "legacy route fixture creation", {
        "network_id": "stage07-legacy", "description": "Stage 07 migration route",
        "network": "198.51.100.0/24", "peer": peers[PEERS[0]][2], "groups": [group],
        "enabled": True, "metric": 101, "masquerade": True, "keep_route": False,
    }, token=token)
    event_key = create_audit_marker(http, token, "stage07-audit-marker")
    return pat, policy, route, event_key


def create_audit_marker(http, token, name):
    return http.json("/api/setup-keys", "activity fixture creation", {
        "name": name, "type": "one-off", "expires_in": 900, "usage_limit": 1, "auto_groups": [],
    }, token=token)["id"]


def sql_identity(value):
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value):
        raise LabError("unexpected fixture database object identifier")
    return value


def verify_stores(cfg, owner, event_key):
    owner, event_key = sql_identity(owner), sql_identity(event_key)
    checks = {
        "main": f"EXISTS (SELECT 1 FROM users WHERE id='{owner}') AND to_regclass('public.password') IS NULL",
        "auth": "EXISTS (SELECT 1 FROM password WHERE email='stage07-migration-owner@example.test') "
                "AND to_regclass('public.setup_keys') IS NULL",
        "events": f"EXISTS (SELECT 1 FROM events WHERE target_id='{event_key}' AND activity=12) "
                  "AND to_regclass('public.password') IS NULL",
    }
    for field, query in checks.items():
        pg.retry(lambda: pg.sql(cfg, f"SELECT {query};", pg.DBS[field]) == "t",
                 f"the {field} PostgreSQL store did not retain its isolated fixture row", seconds=20)


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def archive_stores(backup, cfg):
    for store, database in pg.DBS.items():
        path = backup / f"{store}.dump"
        with path.open("xb") as target:
            dump = subprocess.run(pg.as_pg(pg.PG_BIN / "pg_dump", "--format=custom", "--no-password",
                                          "-h", pg.PG_HOME / "socket", "-p", cfg["pg_port"],
                                          "-U", pg.PG_USER, "-d", database), stdout=target,
                                  stderr=subprocess.PIPE, timeout=30, check=False)
            if dump.returncode or not target.tell():
                raise LabError(f"native PostgreSQL {store} backup failed")
            target.flush()
            os.fsync(target.fileno())
        with path.open("rb") as data:
            catalog = subprocess.run(pg.as_pg(pg.PG_BIN / "pg_restore", "--list"), stdin=data,
                                     capture_output=True, timeout=20, check=False)
            if catalog.returncode or b"TABLE DATA" not in catalog.stdout:
                raise LabError(f"PostgreSQL {store} backup catalog verification failed")


def files(root):
    result = {}
    for entry in root.rglob("*"):
        if entry.is_symlink() or not (entry.is_file() or entry.is_dir()):
            raise LabError("unexpected nonregular file in a Stage 07 backup")
        if entry.is_file():
            result[entry.relative_to(root).as_posix()] = sha256(entry)
    return result


def backup_state(work, cfg, legacy_config, credential):
    backup = work / "verified-backup"
    backup.mkdir(mode=0o700)
    archive_stores(backup, cfg)
    state = backup / "state"
    state.mkdir(mode=0o700)
    for source in (legacy_config, credential, pg.WORK / "credentials/shared.json"):
        shutil.copy2(source, state / source.name)
    for hostname in PEERS:
        target = state / hostname
        target.mkdir(mode=0o700)
        for path in ("client-state", "client.json"):
            source = work / hostname / path
            if source.is_dir() and not source.is_symlink():
                files(source)
                shutil.copytree(source, target / path)
            elif source.is_file() and not source.is_symlink():
                shutil.copy2(source, target / path)
        if not files(target):
            raise LabError("the old client did not persist its versioned profile")
    manifest = work / "verified-backup.sha256.json"
    put(manifest, json.dumps(files(backup), sort_keys=True))
    require_backup(backup, manifest)
    return backup, manifest


def require_backup(backup, manifest):
    if files(backup) != json.loads(manifest.read_text(encoding="ascii")):
        raise LabError("the protected restore inputs do not match their recorded digests")


def target_config(cfg):
    command = pg.management_cmd(cfg, "left", "normal")
    settings = json.loads(Path(command[-1]).read_text(encoding="utf-8"))
    # Keep old client interoperability while activating the new Signal ownership format.
    issuer = pg.WORK / "stage07-peer-issuer.pem"
    checked_command(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(issuer)],
                    "generate disposable candidate peer-authentication issuer", timeout=10)
    issuer.chmod(0o600)
    envelope = put(pg.WORK / "stage07-signal-envelope", secrets.token_hex(32) + "\n")
    redis_password = put(pg.WORK / "stage07-signal-redis.secret", cfg["secrets"]["redis"] + "\n")
    signal_profile = put(pg.WORK / "stage07-signal.yml", json.dumps({
        "redisAddress": f"{cfg['left']}:{cfg['redis_port']}", "redisUsername": "stage05",
        "redisPasswordFile": str(redis_password), "namespace": "stage07-migrated-signal",
        "instanceID": "stage07-migrated", "leaseTTL": "15s", "timeout": "1s",
        "signingKeyFile": str(envelope),
    }))
    server = settings["server"]
    server["listenAddress"] = f"{cfg['left']}:{cfg['management_port']}"
    server["peerAuth"] = {"signingKeyFile": str(issuer), "required": False}
    server["signalHAConfigFile"] = str(signal_profile)
    return put(pg.WORK / "candidate-combined.yml", json.dumps(settings))


def reopen_fresh_postgres(cfg):
    stop_unit(pg.PG_SERVICE)
    data, candidate = pg.PG_HOME / "data", pg.PG_HOME / "candidate-data"
    data.rename(candidate)
    data.mkdir(mode=0o700)
    owner = pwd.getpwnam(pg.PG_USER).pw_uid
    os.chown(data, owner, -1)
    pwfile = put(pg.PG_HOME / "restore-bootstrap", secrets.token_hex(32) + "\n")
    os.chown(pwfile, owner, -1)
    try:
        checked_command(pg.as_pg(pg.PG_BIN / "initdb", "-D", data, f"--username={pg.PG_USER}",
                                 "--auth-local=peer", "--auth-host=scram-sha-256", "--no-locale", "--encoding=UTF8",
                                 "--pwfile", pwfile), "initialize clean native PostgreSQL restore target", timeout=75)
    finally:
        pwfile.unlink()
    # The previous cluster's host rules contain only the fixture roles and loopback addresses.
    shutil.copyfile(candidate / "pg_hba.conf", data / "pg_hba.conf")
    pg.start_pg(cfg)
    for role, database in pg.DBS.items():
        pg.sql(cfg, f"CREATE ROLE {database} LOGIN PASSWORD '{cfg['secrets'][role]}';\n"
                    f"CREATE DATABASE {database} OWNER {database};")
    pg.check_pg_roles(cfg)
    return candidate.is_dir()


def restore_stores(cfg, backup):
    expected = {"main": "setup_keys", "auth": "password", "events": "events"}
    for role, database in pg.DBS.items():
        if pg.sql(cfg, f"SELECT to_regclass('public.{expected[role]}') IS NULL;", database) != "t":
            raise LabError(f"the {role} PostgreSQL restore target was not blank")
        with (backup / f"{role}.dump").open("rb") as archive:
            result = subprocess.run(pg.as_pg(pg.PG_BIN / "pg_restore", "--single-transaction", "--exit-on-error",
                                             "--no-password", "-h", pg.PG_HOME / "socket", "-p", cfg["pg_port"],
                                             "-U", pg.PG_USER, "-d", database), stdin=archive,
                                    capture_output=True, timeout=35, check=False)
            if result.returncode:
                raise LabError(f"verified PostgreSQL {role} archive failed clean restore")


def restore_files(work, backup, legacy_config, credential):
    state = backup / "state"
    for target in (legacy_config, credential, pg.WORK / "credentials/shared.json"):
        shutil.copy2(state / target.name, target)
    for hostname in PEERS:
        peer = work / hostname
        with tempfile.TemporaryDirectory(prefix="rollback-state-", dir=work) as archived:
            for name in ("client-state", "client.json"):
                existing, preserved = peer / name, state / hostname / name
                if existing.exists():
                    existing.rename(Path(archived) / name)
                if preserved.is_dir():
                    shutil.copytree(preserved, existing)
                elif preserved.is_file():
                    shutil.copy2(preserved, existing)


def open_owner(http, discovery, callback, state):
    email, password, owner, pat, policy, route, _, _ = state
    token = authenticate(http, discovery, callback, email, password)
    for current, label in ((token, "OIDC"), (pat, "owner-scoped PAT")):
        if http.json("/api/users/current", f"retained {label}", token=current).get("id") != owner:
            raise LabError(f"the migration changed the persisted {label} identity")
    current_policy = pg.policy(http, token)
    for key in ("id", "name", "enabled"):
        if current_policy.get(key) != policy.get(key):
            raise LabError("the migration changed the persisted policy")
    current_route = http.json(f"/api/routes/{route['id']}", "retained route", token=token)
    for key in ("id", "network", "network_id", "peer", "groups", "enabled", "metric", "masquerade"):
        if current_route.get(key) != route.get(key):
            raise LabError("the migration changed the persisted network route")
    return token


def reconnect_peers(work, cfg, http, token, identities, old_server=False):
    for index, (hostname, identity) in enumerate(identities.items()):
        # A legacy agent stays authenticated during migration. The other agent also
        # exercises the supported binary upgrade using the same profile.
        client = cfg["legacy_client"] if old_server or index == 0 else cfg["client"]
        phase = "stage07_restored_peer_sync" if old_server else "stage07_upgraded_peer_sync"
        address, key = enroll_client(work / hostname, client, http.base, None, token, http, scenario=phase,
                                     hostname=hostname)
        if (address, key, peer_identity(http, token, address)) != identity:
            raise LabError("an existing peer changed its address, key, or management ID")


def legacy_baseline(work, cfg):
    legacy_config = write_legacy_config(cfg)
    endpoint = f"{cfg['left']}:{cfg['management_port']}"
    with application(cfg, cfg["legacy_server"], legacy_config, work, "legacy", setup_required=True) as (http, discovery, callback):
        email, password, owner, token = bootstrap_owner(http, discovery, callback, "stage07-migration")
        identities = enroll(work, cfg, http, token)
        pat, policy, route, event_key = create_objects(http, token, owner, identities)
        verify_stores(cfg, owner, event_key)
        credential = proxy.issue(cfg["legacy_server"], legacy_config, work)
        proxy.verify(cfg["probe"], endpoint, credential, work, "legacy")
        emit("stage07_old_fork_postgres_baseline", "PASS", real_peers=len(identities), main_auth_event_stores=3,
             oauth_owner=True, scoped_owner_pat=True, policy=True, route=True, audit=True)
    return legacy_config, credential, (email, password, owner, pat, policy, route, event_key, identities)


def change_exists(cfg, marker, present):
    marker = sql_identity(marker)
    expected = "t" if present else "f"
    tables = {"main": ("setup_keys", "id"), "events": ("events", "target_id")}
    for store, (table, field) in tables.items():
        pg.retry(lambda: pg.sql(cfg, f"SELECT EXISTS (SELECT 1 FROM {table} WHERE {field}='{marker}');",
                                pg.DBS[store]) == expected,
                 f"the recovery marker had unexpected visibility in the {store} store", seconds=15)


def secondary_config(cfg, primary):
    settings = json.loads(primary.read_text(encoding="utf-8"))
    server = settings["server"]
    signal = json.loads(Path(server["signalHAConfigFile"]).read_text(encoding="utf-8"))
    signal["instanceID"] = "stage07-rolling-replica"
    server["signalHAConfigFile"] = str(put(pg.WORK / "stage07-secondary-signal.yml", json.dumps(signal)))
    server["listenAddress"] = f"{cfg['right']}:{cfg['management_port']}"
    server["healthcheckAddress"] = f"{cfg['right']}:{cfg['health_port']}"
    server["metricsPort"] = cfg["metrics_port"] + 3
    server["stunPorts"] = [cfg["stun_port"] + 1]
    return put(pg.WORK / "stage07-secondary-combined.yml", json.dumps(settings))


def rolling(work, cfg, config, primary, state, token):
    owner = state[2]
    staged = secondary_config(cfg, config)
    shared_key = transport_key({"work": work}, primary.base)
    start = time.monotonic()
    for binary, phase in ((cfg["rolling_server"], "stage06-rolling"), (cfg["combined"], "stage07-rolling")):
        with application(cfg, binary, staged, work, phase, setup_required=False, role="right") as (replica, _, _):
            pg.retry(lambda: replica.call("/health/signal-ha")[0] == 204,
                     "rolling Signal replica did not become healthy", seconds=20)
            for endpoint in (replica, primary):
                if endpoint.json("/api/users/current", "rolling owner validation", token=token).get("id") != owner:
                    raise LabError("a rolling replica did not authorize the existing owner")
                if transport_key({"work": work}, endpoint.base) != shared_key:
                    raise LabError("the rolling release changed the shared Management transport identity")
            emit("stage07_compatible_rolling_replica_ready", "PASS", phase=phase, shared_wire_identity=True)
    if primary.json("/api/users/current", "serving peer after rolling replacement", token=token).get("id") != owner:
        raise LabError("the primary Management service failed after rolling one replica")
    emit("stage07_compatible_rolling_stage06_to_stage07", "PASS", primary_serving=True,
         elapsed_seconds=round(time.monotonic() - start, 3))


def migration(work, cfg, legacy_config, credential, state, backup, manifest, recovery_point):
    _, _, owner, _, _, _, event, identities = state
    endpoint = f"{cfg['left']}:{cfg['management_port']}"
    with socket.socket() as old_listener:
        old_listener.settimeout(2)
        if old_listener.connect_ex((cfg['left'], cfg['management_port'])) == 0:
            raise LabError("the legacy service was not quiesced before starting the new deployment")
    config = target_config(cfg)
    rolling_failed = False
    with application(cfg, cfg["combined"], config, work, "candidate", setup_required=False) as (http, discovery, callback):
        pg.retry(lambda: http.call("/health/signal-ha")[0] == 204,
                 "versioned Signal ownership did not become healthy at cutover", seconds=20)
        token = open_owner(http, discovery, callback, state)
        reconnect_peers(work, cfg, http, token, identities)
        proxy.verify(cfg["probe"], endpoint, credential, work, "upgraded")
        verify_stores(cfg, owner, event)
        emit("stage07_postgres_maintenance_cutover", "PASS", legacy_and_new_peers_reused_profiles=True,
             target_signal_ha=True, protected_control_files=True, preserved_owner_and_pat=True, policy_route_audit=True,
             recovery_seconds=round(time.monotonic() - recovery_point, 3))
        try:
            rolling(work, cfg, config, http, state, token)
        except LabError as exc:
            # Restore qualification still runs if a compatibility assertion fails.
            rolling_failed = True
            emit("stage07_compatible_rolling_stage06_to_stage07", "FAIL", reason=str(exc))
        marker = create_audit_marker(http, token, "stage07-after-recovery-point")
        change_exists(cfg, marker, present=True)
        latest_acknowledged = time.monotonic()

    start = time.monotonic()
    require_backup(backup, manifest)
    if not reopen_fresh_postgres(cfg):
        raise LabError("the candidate data directory was not isolated for analysis")
    restore_stores(cfg, backup)
    restore_files(work, backup, legacy_config, credential)
    with application(cfg, cfg["legacy_server"], legacy_config, work, "restored-legacy", setup_required=False) as (
            http, discovery, callback):
        token = open_owner(http, discovery, callback, state)
        reconnect_peers(work, cfg, http, token, identities, old_server=True)
        proxy.verify(cfg["probe"], endpoint, credential, work, "restored")
        verify_stores(cfg, owner, event)
        change_exists(cfg, marker, present=False)
        emit("stage07_clean_backup_restore_with_legacy_binaries", "PASS", restored_postgres_stores=3,
             restored_versioned_files=True, real_peers=len(identities), preserved_owner_and_pat=True, policy_route_audit=True,
             verified_post_backup_writes_missing=1)
        emit("stage07_backup_restore_timing", "PASS", elapsed_seconds=round(time.monotonic() - start, 3),
             data_loss_window_seconds=round(latest_acknowledged - recovery_point, 3))
    if rolling_failed:
        raise LabError("the compatible rolling replacement failed")


def qualify(root, baseline):
    cfg = configuration(root, baseline)
    with tempfile.TemporaryDirectory(prefix="netbird-stage07-", dir="/var/lib") as temporary:
        work = Path(temporary)
        try:
            pg.prepare_pg(cfg)
            start_redis(cfg)
            legacy_config, credential, state = legacy_baseline(work, cfg)
            recovery_point = time.monotonic()
            backup, manifest = backup_state(work, cfg, legacy_config, credential)
            emit("stage07_quiesced_postgres_archive_verification", "PASS", custom_archives=3,
                 checked_catalogs=True, protected_file_digests=True)
            if not baseline:
                migration(work, cfg, legacy_config, credential, state, backup, manifest, recovery_point)
        finally:
            stop_unit(pg.REDIS_SERVICE)
            stop_unit(pg.PG_SERVICE)
    emit("stage07_upgrade_cleanup", "PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("baseline", "qualify"))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require_guest()
        require_tun()
        emit("stage07_public_redaction_canary", "PASS", marker="nbx_Stage07SyntheticCanary2026")
        qualify(Path.cwd(), baseline=args.action == "baseline")
    except LabError as exc:
        emit("stage07_upgrade_fixture", "FAIL", reason=str(exc))
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        frames = [f"{Path(frame.filename).name}:{frame.lineno}" for frame in traceback.extract_tb(exc.__traceback__)
                  if Path(frame.filename).name == Path(__file__).name]
        emit("stage07_upgrade_fixture", "FAIL", reason=type(exc).__name__, locations=frames[-3:])
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
