# stage03_postgres_app.py|tests/integration/guest/stage03_postgres_app.py|rev 1.0.0

"""Exercise NetBranch's real management, authentication, and event PostgreSQL stores."""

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
    if sql(fixture, "netbranch", f"""SELECT
          EXISTS(SELECT 1 FROM users WHERE id = '{owner_id}')
          AND EXISTS(SELECT 1 FROM setup_keys WHERE id = '{key_id}' AND name = '{KEY_NAME}')
          AND to_regclass('public.password') IS NULL
          AND to_regclass('public.events') IS NULL;""") != "t":
        raise LabError("management owner and API-created setup key were not isolated in netbranch")

    if sql(fixture, "netbranch_auth", f"""SELECT
          EXISTS(SELECT 1 FROM password WHERE email = '{OWNER_EMAIL}')
          AND to_regclass('public.setup_keys') IS NULL
          AND to_regclass('public.events') IS NULL;""") != "t":
        raise LabError("the OAuth owner credential was not isolated in netbranch_auth")

    query = f"""SELECT
          EXISTS(SELECT 1 FROM events WHERE activity = 12 AND target_id = '{key_id}')
          AND to_regclass('public.setup_keys') IS NULL
          AND to_regclass('public.password') IS NULL;"""
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if sql(fixture, "netbranch_events", query) == "t":
            return
        time.sleep(0.25)
    raise LabError("the asynchronous setup-key audit event was not isolated in netbranch_events")


def no_sqlite_fallback(fixture):
    area = fixture.root / "service-state/netbranch"
    for name in ("store.db", "idp.db", "events.db"):
        if (area / name).exists():
            raise LabError("the PostgreSQL-backed application created an unexpected SQLite database")


def run_postgres_app(fixture):
    raise LabError("pre-cutover identity scenario retired; use the revision acceptance fixtures")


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
    raise SystemExit("This pre-cutover identity suite is retired. Use the revision acceptance fixtures.")
