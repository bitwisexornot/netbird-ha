# stage03_postgres_app.py|tests/integration/guest/stage03_postgres_app.py|rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Exercise NetBird's real management, authentication, and event PostgreSQL stores."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from stage01 import GuestHTTP, LabError, authenticate, bootstrap_owner, checked_command, emit, require_guest, store_private
from stage03 import FIRST, InstallerFixture
from stage03_lifecycle import (
    APP, ICU_SHA256, PG, POSTGRES_PORT, POSTGRES_SHA256, SERVICES,
    checked_copy, control, product_profiles, require_healthy, require_root,
    runtime_profile, seed_geo, service_control, sql, test_units, unit_stat,
)


OWNER_EMAIL = "stage03-postgres-owner@example.test"
KEY_NAME = "stage03-pg-audit-marker"
SAFE_ID = re.compile(r"[A-Za-z0-9_:-]{1,128}\Z")


def pg_ready_profile(path):
    endpoint = {"address": "127.0.0.1", "port": POSTGRES_PORT}
    store_private(path, json.dumps({
        "services": [{
            "unit": PG,
            "ports": [{**endpoint, "protocol": "tcp"}],
            "readiness": {**endpoint, "kind": "tcp"},
        }],
        "readiness_timeout_seconds": 30,
    }))


def configure_postgres_app(fixture, combined_profile, credentials):
    profile = json.loads(combined_profile.read_text(encoding="utf-8"))
    original_config = Path(profile["services"]["netbird"])
    settings = json.loads(original_config.read_text(encoding="utf-8"))
    passfile = fixture.root / "service-config/postgresql.pgpass"
    target = settings["server"]

    def dsn(db_name, user, credentials_setting):
        return (f"host=127.0.0.1 port={POSTGRES_PORT} dbname={db_name} user={user} "
                f"{credentials_setting} sslmode=disable connect_timeout=4")

    target["store"].update(engine="postgres", dsn=dsn("netbird", "netbird_main", f"passfile={passfile}"))
    target["authStore"] = {"engine": "postgres", "dsn": dsn(
        "netbird_auth", "netbird_auth", f"password={credentials['netbird_auth']}",
    )}
    target["activityStore"] = {"engine": "postgres", "dsn": dsn(
        "netbird_events", "netbird_events", f"passfile={passfile}",
    )}

    config = fixture.work / "pgsql-management.yml"
    store_private(config, json.dumps(settings))
    profile["services"]["netbird"] = str(config)
    result = fixture.work / "pgsql-services.json"
    store_private(result, json.dumps(profile))
    return result


def require_db_writes(fixture, key_id, owner_id):
    if not (SAFE_ID.fullmatch(key_id) and SAFE_ID.fullmatch(owner_id)):
        raise LabError("unexpected identifier format in PostgreSQL fixture")
    if sql(fixture, "netbird", f"""SELECT
          EXISTS(SELECT 1 FROM users WHERE id = '{owner_id}')
          AND EXISTS(SELECT 1 FROM setup_keys WHERE id = '{key_id}' AND name = '{KEY_NAME}')
          AND to_regclass('public.password') IS NULL
          AND to_regclass('public.events') IS NULL;""") != "t":
        raise LabError("management owner and API-created setup key were not isolated in netbird")

    if sql(fixture, "netbird_auth", f"""SELECT
          EXISTS(SELECT 1 FROM password WHERE email = '{OWNER_EMAIL}')
          AND to_regclass('public.setup_keys') IS NULL
          AND to_regclass('public.events') IS NULL;""") != "t":
        raise LabError("the OAuth owner credential was not isolated in netbird_auth")

    query = f"""SELECT
          EXISTS(SELECT 1 FROM events WHERE activity = 12 AND target_id = '{key_id}')
          AND to_regclass('public.setup_keys') IS NULL
          AND to_regclass('public.password') IS NULL;"""
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if sql(fixture, "netbird_events", query) == "t":
            return
        time.sleep(0.25)
    raise LabError("the asynchronous setup-key audit event was not isolated in netbird_events")


def no_sqlite_fallback(fixture):
    area = fixture.root / "service-state/netbird"
    for name in ("store.db", "idp.db", "events.db"):
        if (area / name).exists():
            raise LabError("the PostgreSQL-backed application created an unexpected SQLite database")


def run_postgres_app(fixture):
    package = checked_copy(fixture, "postgres_package", POSTGRES_SHA256)
    libicu = checked_copy(fixture, "libicu_package", ICU_SHA256)
    if subprocess.run(["dpkg-query", "-W", "libicu76"], capture_output=True, check=False, timeout=5).returncode:
        checked_command(["dpkg", "--install", str(libicu)], "install staged guest libicu76", timeout=35)

    initial_profile, base = product_profiles(fixture, package)
    pg_profile = fixture.work / "pg-only-services.json"
    raw = json.loads(initial_profile.read_text(encoding="utf-8"))
    store_private(pg_profile, json.dumps({**raw, "services": {}}))
    pg_ready = fixture.work / "pg-only-ready.json"
    pg_ready_profile(pg_ready)
    full_ready = fixture.work / "pg-app-ready.json"
    runtime_profile(full_ready, readiness_timeout=45)

    with test_units():
        fixture.run(fixture.config("postgres-app-stage"), "stage", timeout=100)
        service_control(fixture, pg_profile, "prepare")
        fixture.run(fixture.config("postgres-only-install", runtime=pg_ready), "activate", timeout=90)
        require_healthy((PG,))
        service_control(fixture, pg_profile, "provision")

        secret_path = fixture.root / "service-config/postgresql-secrets.json"
        secret_bytes = secret_path.read_bytes()
        identity = hashlib.sha256(secret_bytes).digest()
        full_profile = configure_postgres_app(fixture, initial_profile, json.loads(secret_bytes))
        service_control(fixture, full_profile, "prepare")
        seed_geo(fixture)

        complete = fixture.config("postgres-app-install", runtime=full_ready)
        fixture.run(complete, "activate", timeout=105)
        require_healthy(SERVICES)
        require_root(fixture, FIRST, "the PostgreSQL-backed application did not activate")
        http = GuestHTTP(base)
        callback = base + "/nb-auth"
        discovery = http.json("/oauth2/.well-known/openid-configuration", "PostgreSQL-backed OAuth discovery")
        email, password, owner_id, token = bootstrap_owner(http, discovery, callback, "stage03-postgres")
        if email != OWNER_EMAIL:
            raise LabError("unexpected PostgreSQL fixture owner email")
        key = http.json("/api/setup-keys", "PostgreSQL-backed setup-key API", {
            "name": KEY_NAME, "type": "one-off", "expires_in": 900,
            "usage_limit": 1, "auto_groups": [],
        }, token=token)
        key_id = key.get("id")
        enrollment_key = key.get("key")
        if not isinstance(key_id, str) or not isinstance(enrollment_key, str) or not enrollment_key:
            raise LabError("the PostgreSQL-backed setup-key API did not return the new key")
        require_db_writes(fixture, key_id, owner_id)
        no_sqlite_fallback(fixture)
        emit("installer_postgres_app_stores", "PASS", management=True, auth=True, events=True, isolated=True)

        invocation_ids = {unit: unit_stat(unit, "InvocationID") for unit in (APP, PG)}
        if control("stop", APP, PG, timeout=50).returncode:
            raise LabError("cannot stop NetBird and PostgreSQL for the persistence check")
        fixture.run(complete, "activate", timeout=105)
        require_healthy(SERVICES)
        if any(not before or unit_stat(unit, "InvocationID") == before for unit, before in invocation_ids.items()):
            raise LabError("NetBird and PostgreSQL did not both restart")
        restarted = GuestHTTP(base)
        discovery = restarted.json("/oauth2/.well-known/openid-configuration", "restarted PostgreSQL OAuth discovery")
        token = authenticate(restarted, discovery, callback, email, password)
        if restarted.json("/api/users/current", "restarted PostgreSQL-backed owner", token=token).get("id") != owner_id:
            raise LabError("the PostgreSQL-backed owner's API identity changed after restart")
        require_db_writes(fixture, key_id, owner_id)
        no_sqlite_fallback(fixture)
        if hashlib.sha256(secret_path.read_bytes()).digest() != identity:
            raise LabError("PostgreSQL role credentials changed after restart")
        journal = checked_command(["journalctl", "-b", "-u", APP, "-u", PG,
                                   "--no-pager", "-o", "cat", "-n", "2000"],
                                  "read bounded application and PostgreSQL logs", timeout=10)
        role_secrets = json.loads(secret_bytes).values()
        if any(value.encode() in journal for value in (password, enrollment_key, *role_secrets)):
            raise LabError("PostgreSQL application logs exposed a fixture credential")
        emit("installer_postgres_app_persistence", "PASS", application_restarted=True, postgres_restarted=True,
             oauth_owner=True, management_data=True, audit_event=True, credentials_absent_from_logs=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    try:
        require_guest()
        os.umask(0o077)
        with tempfile.TemporaryDirectory(prefix="nb-pg-app-", dir="/var/lib") as directory:
            work = Path(directory)
            work.chmod(0o755)
            run_postgres_app(InstallerFixture(work, args.config))
        emit("installer_postgres_app_cleanup", "PASS")
    except LabError as exc:
        emit("installer_postgres_app", "FAIL", reason=str(exc))
        return 1
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        emit("installer_postgres_app", "FAIL", reason=f"fixture error ({type(exc).__name__})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
