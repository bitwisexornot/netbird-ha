# revision_migration.py|tests/integration/guest/revision_migration.py|rev 1.0.0

"""Plan and approve one disposable, offline, empty-site migration in Debian QEMU."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess

from remote_postgresql import sql
from revision_issuer import ISSUER, SUBJECT, TENANT
from revision_postgresql import WORK, STORES
from stage01 import LabError, checked_command, emit, require_guest, store_private

OWNER = "owner-test"
DATABASE = STORES["management"]


def migrate(tool):
    if sql(DATABASE, "SELECT count(*) FROM pg_tables WHERE schemaname='public'") != "0":
        raise LabError("the fresh-site test requires an empty Management database")
    path = WORK / "plan.json"
    store_private(path, json.dumps({
        "version": 1, "dsnFile": str(WORK / "management.dsn"),
        "operationID": "00000000-0000-4000-8000-000000000002", "tenant": TENANT, "issuer": ISSUER,
        "newSite": {"accountID": TENANT, "userID": OWNER, "subject": SUBJECT},
        "bindings": [], "groups": [],
    }))
    command = [str(tool.resolve(strict=True)), "-config", str(path), "-action"]
    report = json.loads(checked_command([*command, "plan"], "principal inventory", timeout=60))
    approval = report.get("approvalSHA256")
    if not isinstance(approval, str) or not re.fullmatch("[0-9a-f]{64}", approval) or report.get("blockers"):
        raise LabError("fresh site inventory requires review")
    apply = [*command, "apply", "-approval"]
    refused = subprocess.run([*apply, "0" * 64], capture_output=True, check=False, timeout=60)
    if refused.returncode != 1 or b"migration refused" not in refused.stderr:
        raise LabError("wrong approval must be refused")
    if sql(DATABASE, "SELECT count(*) FROM pg_tables WHERE schemaname='public'") != "0":
        raise LabError("dry run or bad approval changed the empty database")
    emit("revision_offline_plan", "PASS", wrong_approval_rejected=True, dry_run_empty=True)
    for attempt in range(2):
        result = json.loads(checked_command([*apply, approval], "approved migration", timeout=420))
        if not result.get("applied") or result.get("blockers"):
            raise LabError("approved migration lacks an applied receipt")
        state = sql(DATABASE, """SELECT b.subject, u.id, u.account_id, u.role::text FROM authority_bindings b
            JOIN users u ON b.user_id = u.id AND b.account_id = u.account_id""")
        if state != f"{SUBJECT}|{OWNER}|{TENANT}|owner":
            raise LabError("fresh site must have exactly one approved owner")
        emit("revision_migration_apply", "PASS", replay=bool(attempt), owner_count=1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", required=True, type=Path)
    args = parser.parse_args()
    require_guest()
    os.umask(0o077)
    migrate(args.tool)
