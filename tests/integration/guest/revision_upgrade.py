# revision_upgrade.py|tests/integration/guest/revision_upgrade.py|rev 1.0.0

"""Exercise conversion of a populated schema in a disposable copy of the guest test database."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

from remote_postgresql import CLUSTER, sql
from revision_issuer import ISSUER, SUBJECT, TENANT
from revision_migration import DATABASE, OWNER
from revision_postgresql import WORK
from stage01 import LabError, checked_command, emit, require_guest, store_private


@contextmanager
def clone_for_review(*, retain_authority=False):
    # Keep the original installation and all of its receipts intact.
    clone = "upgrade_" + uuid.uuid4().hex
    if sql(DATABASE, "SELECT count(*) FROM authority_bindings") != "1":
        raise LabError("expected the seeded test site before cloning")
    hba = CLUSTER / "pg_hba.conf"
    rules = hba.read_text()
    sql("postgres", f"CREATE DATABASE {clone} OWNER {DATABASE} TEMPLATE {DATABASE}")
    try:
        sql("postgres", f"REVOKE ALL ON DATABASE {clone} FROM PUBLIC")
        if sql(clone, "SELECT current_database()") != clone:
            raise LabError("cannot verify the disposable upgrade copy")
        if not retain_authority:
            sql(clone, """DROP FUNCTION IF EXISTS authority_retire_principal() CASCADE;
                DROP TABLE IF EXISTS authority_notifications,authority_receipts,authority_leases,
                authority_groups,authority_bindings,authority_site CASCADE""")
        hba.write_text(f"hostssl {clone} {DATABASE} 127.0.0.1/32 scram-sha-256\n" + rules)
        sql("postgres", "SELECT pg_reload_conf()")
        yield clone
    finally:
        hba.write_text(rules)
        sql("postgres", "SELECT pg_reload_conf()")
        sql("postgres", f"DROP DATABASE {clone}")


def upgrade(tool):
    with tempfile.TemporaryDirectory(dir=WORK) as temporary, clone_for_review() as clone:
        directory = Path(temporary)
        dsn = directory / "copy.dsn"
        original = (WORK / "management.dsn").read_text()
        if f"/{DATABASE}?" not in original:
            raise LabError("unexpected test DSN")
        store_private(dsn, original.replace(f"/{DATABASE}?", f"/{clone}?"))
        owner = {"accountID": TENANT, "userID": OWNER, "subject": SUBJECT,
                 "oldIssuer": "https://legacy.example", "role": "owner"}
        plan = {"version": 1, "dsnFile": str(dsn), "operationID": str(uuid.uuid4()), "tenant": TENANT,
                "issuer": ISSUER, "bindings": [owner], "groups": []}

        def command(name, entries):
            config = directory / f"{name}.json"
            store_private(config, json.dumps({**plan, "bindings": entries}))
            return [str(tool.resolve(strict=True)), "-config", str(config), "-action"]

        for key, entries in [("missing", []), ("wrong", [{**owner, "accountID": "other"}]),
                             ("collision", [owner, owner])]:
            denied = subprocess.run([*command(key, entries), "plan"], check=False, capture_output=True, timeout=60)
            if denied.returncode != 1 or not json.loads(denied.stdout).get("blockers"):
                raise LabError("unsafe existing owner mapping was not blocked at inventory")
        safe = command("review", [owner])
        report = json.loads(checked_command([*safe, "plan"], "existing owner inventory", timeout=60))
        if (not report["database"].startswith(clone + "/") or report["blockers"]
                or report["beforeCounts"]["principals"] != 1 or report["beforeCounts"]["accounts"] != 1):
            raise LabError("incomplete clone inventory")
        apply = [*safe, "apply", "-approval", report["approvalSHA256"]]
        sql(clone, "UPDATE users SET blocked=true")
        stale = subprocess.run(apply, check=False, capture_output=True, timeout=60)
        if stale.returncode != 1 or b"migration refused" not in stale.stderr:
            raise LabError("inventory drift escaped approval")
        sql(clone, "UPDATE users SET blocked=false")
        for _ in range(2):
            result = json.loads(checked_command(apply, "existing owner apply and replay", timeout=120))
            if (not result["applied"] or result["beforeCounts"] != report["beforeCounts"]
                    or any(result["afterCounts"][key] != count for key, count in result["beforeCounts"].items())):
                raise LabError("migration did not preserve inventory counts")
        saved = sql(clone, """SELECT b.subject, u.id, u.account_id, u.role::text, b.previous_issuer
            FROM authority_bindings b JOIN users u ON b.user_id = u.id AND b.account_id = u.account_id""")
        if saved != f"{SUBJECT}|{OWNER}|{TENANT}|owner|https://legacy.example":
            raise LabError("existing owner mapping was changed")
    emit("revision_existing_owner_conversion", "PASS", owner_preserved=True, replay=True, inventory_drift_refused=True,
         missing_owner_refused=True, cross_account_refused=True, duplicate_refused=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", required=True, type=Path)
    args = parser.parse_args()
    require_guest()
    os.umask(0o077)
    upgrade(args.tool)
