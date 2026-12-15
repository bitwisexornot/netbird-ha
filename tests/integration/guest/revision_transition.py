# revision_transition.py|tests/integration/guest/revision_transition.py|rev 1.0.0

"""Exercise dual approval on a private clone while the upstream test service is stopped."""

import json
import os
import pwd
import re
import shutil
import socket
import subprocess
from urllib.parse import urlsplit

from remote_postgresql import sql
from revision_issuer import b64url
from revision_migration import DATABASE
from revision_upgrade import clone_for_review
from stage01 import LabError, checked_command, emit, store_private
from stage03 import digest
from stage03_lifecycle import APP, REDIS_PORT


def check_marker(work, expected):
    # The fixture's Redis endpoint is restricted to the disposable guest's
    # loopback. Keep both its password and the authority marker off argv.
    redis = urlsplit((work / "redis.url").read_text())
    if (redis.hostname, redis.port, redis.username) != ("127.0.0.1", REDIS_PORT, "lab"):
        raise LabError("unexpected test marker endpoint")
    keys = ":".join(b64url(component) for component in (b"fixture", b"management", b"deployment"))
    marker = f"netbird:ha:v1:{keys}:authority"
    with socket.create_connection(("127.0.0.1", REDIS_PORT), timeout=8) as conn:
        with conn.makefile("rb") as reader:
            conn.sendall(f"AUTH lab {redis.password}\r\nGET {marker}\r\n".encode("ascii"))
            if (reader.readline(64) != b"+OK\r\n" or reader.readline(64) != f"${len(expected)}\r\n".encode()
                    or reader.readline(256) != expected.encode() + b"\r\n"):
                raise LabError("Redis marker does not match the recorded deployment")


def exercise_cutover(work, tool):
    checked_command(["systemctl", "stop", APP], "stop Management before cloning test state", timeout=60)
    account = pwd.getpwnam("nbha-server")
    executable = work / "identity-cutover"
    shutil.copyfile(tool, executable)
    executable.chmod(0o555)

    def private(name, text):
        path = work / name
        store_private(path, text)
        os.chown(path, account.pw_uid, account.pw_gid)
        path.chmod(0o400)
        return str(path)

    with clone_for_review(retain_authority=True) as clone:
        source = json.loads((work / "management.yml").read_text())
        ha = json.loads((work / "management-ha.yml").read_text())
        primary = (work / "primary.dsn").read_text()
        if f"/{DATABASE}?" not in primary:
            raise LabError("unrecognized primary URL")
        ha["postgresDSNFile"] = private("clone.dsn", primary.replace(f"/{DATABASE}?", f"/{clone}?"))
        source["server"]["managementHAConfigFile"] = private("clone-ha.yml", json.dumps(ha))
        config = private("clone.yml", json.dumps(source))
        command = ["runuser", "-u", account.pw_name, "--", str(executable), "-config", config, "-action"]
        table = "netbird_management_ha_deployment"
        marker = sql(clone, f"SELECT authority_id FROM {table} WHERE singleton AND initialized")
        if not marker or marker != sql(DATABASE, f"SELECT authority_id FROM {table}"):
            raise LabError("copy is missing a unique initialized deployment")
        check_marker(work, marker)
        previous = "a" * 64
        sql(clone, f"UPDATE {table} SET fingerprint='{previous}'")
        approval = checked_command([*command, "plan"], "HA deployment review", timeout=45).decode().strip()
        if not re.fullmatch("[0-9a-f]{64}", approval):
            raise LabError("no approval digest from review")
        repeat = checked_command([*command, "plan"], "repeat HA deployment review", timeout=45).decode().strip()
        if repeat != approval:
            raise LabError("unchanged reviews disagree")
        apply = [*command, "apply", "-approval", approval, "-peer-approval"]
        rejected = subprocess.run([*apply, "0" * 64], capture_output=True, check=False, timeout=45)
        if rejected.returncode != 1 or b"transition refused" not in rejected.stderr:
            raise LabError("different approvals did not stop the transition")
        if sql(clone, f"SELECT fingerprint FROM {table}") != previous:
            raise LabError("a plan or refused transition changed the deployment")
        sql(clone, f"UPDATE {table} SET fingerprint=repeat('b',64)")
        stale = subprocess.run([*apply, repeat], capture_output=True, check=False, timeout=45)
        if stale.returncode != 1 or b"transition refused" not in stale.stderr:
            raise LabError("stale approvals accepted after a fingerprint change")
        sql(clone, f"UPDATE {table} SET fingerprint='{previous}'")
        receipt = None
        for _ in range(2):
            observed = checked_command([*apply, repeat], "apply deployment transition", timeout=45).decode().strip()
            if observed != approval:
                raise LabError("deployment receipt does not confirm the reviewed digest")
            row = sql(clone, f"""SELECT t.previous,t.approval,t.applied_at FROM authority_transition t
                JOIN {table} h ON h.fingerprint=t.target WHERE h.initialized AND t.previous<>t.target""")
            if not row.startswith(previous + "|" + approval + "|") or (receipt is not None and row != receipt):
                raise LabError("a single durable deployment receipt was expected")
            if sql(clone, f"SELECT authority_id FROM {table}") != marker:
                raise LabError("deployment transition changed the authority identity")
            check_marker(work, marker)
            receipt = row
    emit("revision_clone_transition", "PASS", stale_refused=True, disagreement_refused=True, marker_preserved=True,
         replay=True, independent_hosts=False, tool_sha256=digest(executable))
