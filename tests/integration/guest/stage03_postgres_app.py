# stage03_postgres_app.py|tests/integration/guest/stage03_postgres_app.py|rev 1.0.0

"""Exercise NetBird's real management, authentication, and event PostgreSQL stores."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from stage01 import GuestHTTP, LabError, authenticate, bootstrap_owner, checked_command, emit, require_guest
from stage03 import FIRST, installer_fixture
from stage03_lifecycle import (
    APP, REDIS, control, managed_units, product_profiles, require_healthy, require_root,
    runtime_profile, seed_geo, service_control, sql, test_units, unit_stat, verify_databases,
)


OWNER_EMAIL = "stage03-postgres-owner@example.test"
KEY_NAME = "stage03-pg-audit-marker"
SAFE_ID = re.compile(r"[A-Za-z0-9_:-]{1,128}\Z")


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
    full_profile, base = product_profiles(fixture)
    units = managed_units(fixture)
    full_ready = fixture.work / "pg-app-ready.json"
    runtime_profile(full_ready, readiness_timeout=45, redis=REDIS in units)

    with test_units():
        fixture.run(fixture.config("postgres-app-prepare"), "prepare", timeout=100)
        passfile = fixture.postgres.passfile
        identity = hashlib.sha256(passfile.read_bytes()).digest()
        pg_start = sql(fixture, "postgres", "SELECT pg_postmaster_start_time();")
        service_control(fixture, full_profile, "prepare")
        seed_geo(fixture)

        complete = fixture.config("postgres-app-install", runtime=full_ready)
        fixture.run(complete, "activate", timeout=105)
        require_healthy(units)
        require_root(fixture, FIRST, "the PostgreSQL-backed application did not activate")
        verify_databases(fixture)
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

        app_start = unit_stat(APP, "InvocationID")
        if control("stop", APP, timeout=50).returncode:
            raise LabError("cannot stop NetBird for the persistence check")
        fixture.run(complete, "activate", timeout=105)
        require_healthy(units)
        if not app_start or unit_stat(APP, "InvocationID") == app_start:
            raise LabError("NetBird did not start a new service invocation")
        restarted = GuestHTTP(base)
        discovery = restarted.json("/oauth2/.well-known/openid-configuration", "restarted PostgreSQL OAuth discovery")
        token = authenticate(restarted, discovery, callback, email, password)
        if restarted.json("/api/users/current", "restarted PostgreSQL-backed owner", token=token).get("id") != owner_id:
            raise LabError("the PostgreSQL-backed owner's API identity changed after restart")
        require_db_writes(fixture, key_id, owner_id)
        no_sqlite_fallback(fixture)
        if (hashlib.sha256(passfile.read_bytes()).digest() != identity
                or sql(fixture, "postgres", "SELECT pg_postmaster_start_time();") != pg_start):
            raise LabError("external PostgreSQL identity changed during the application restart")
        journal = checked_command(["journalctl", "-b", "-u", APP,
                                   "--no-pager", "-o", "cat", "-n", "2000"],
                                  "read bounded application logs", timeout=10)
        role_secrets = fixture.postgres.passwords.values()
        if any(value.encode() in journal for value in (password, enrollment_key, *role_secrets)):
            raise LabError("PostgreSQL application logs exposed a fixture credential")
        emit("installer_postgres_app_persistence", "PASS", application_restarted=True, postgres_preserved=True,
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
            with installer_fixture(work, args.config) as fixture:
                run_postgres_app(fixture)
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
