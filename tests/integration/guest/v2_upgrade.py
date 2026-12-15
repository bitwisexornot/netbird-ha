# v2_upgrade.py|tests/integration/guest/v2_upgrade.py|rev 2.0.0
"""Exercise an offline generation transition in a throwaway copy of a QEMU fixture.

Uses three independent ephemeral keys in a single test process. This cannot
replace operator review, external approval issuance or backup qualification.
Use --fresh for a new site after PostgreSQL provisioning, or omit it for
a clone of the seeded, idle installation after revision_acceptance.py.
The --seed-only option targets a new, empty Management fixture directly.
"""

import argparse
from contextlib import contextmanager, nullcontext
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_postgresql import CLUSTER, sql
from v2_cutover import framed, management, marker_server
from revision_issuer import PROFILE, ISSUER, SUBJECT, TENANT
from revision_migration import DATABASE, OWNER
from revision_postgresql import WORK
from revision_upgrade import clone_for_review
from stage01 import LabError, checked_command, emit, require_guest, store_private


def unique():
    return str(uuid.uuid4())


def digest(data):
    return sha256(data).hexdigest()


@contextmanager
def fresh_database():
    """Use an isolated template0 copy, preserving both installed databases."""
    name = "signed_fresh_" + uuid.uuid4().hex
    path = CLUSTER / "pg_hba.conf"
    original = path.read_text()
    sql("postgres", f"CREATE DATABASE {name} OWNER {DATABASE} TEMPLATE template0")
    try:
        sql("postgres", f"REVOKE ALL ON DATABASE {name} FROM PUBLIC")
        path.write_text(f"hostssl {name} {DATABASE} 127.0.0.1/32 scram-sha-256\n" + original)
        sql("postgres", "SELECT pg_reload_conf()")
        yield name
    finally:
        path.write_text(original)
        sql("postgres", "SELECT pg_reload_conf()")
        sql("postgres", f"DROP DATABASE {name}")


def exercise(principal, upgrade, maintain, cutover, redis, directory, clone, fresh, seed_only):
    if fresh and sql(clone, "SELECT count(*) FROM pg_tables WHERE schemaname='public'") != "0":
        raise LabError("the signed new-site test requires an empty guest database")

    def save(name, obj):
        path = directory / name
        raw = obj.decode() if isinstance(obj, bytes) else json.dumps(obj, separators=(",", ":")) + "\n"
        store_private(path, raw)
        return str(path)

    original = (WORK / "management.dsn").read_text()
    if f"/{DATABASE}?" not in original:
        raise LabError("unexpected test DSN")
    dsn = save("copy.dsn", original.replace(f"/{DATABASE}?", f"/{clone}?").encode())
    owner = {"accountID": TENANT, "userID": OWNER, "subject": SUBJECT,
             "oldIssuer": "https://legacy.example", "role": "owner"}
    op = unique()
    prior = {"version": 1, "dsnFile": dsn, "operationID": op, "tenant": TENANT,
             "issuer": ISSUER, "bindings": [owner], "groups": []}
    if fresh:
        prior["bindings"] = []
        prior["newSite"] = {"accountID": TENANT, "userID": OWNER, "subject": SUBJECT}
    migrate = [str(principal.resolve(strict=True)), "-config", save("prior.json", prior), "-action"]
    frozen = checked_command([*migrate, "plan"], "inventory", timeout=60)
    report = json.loads(frozen)
    if (not frozen.endswith(b"\n") or report["applied"] or report["blockers"]
            or report["beforeCounts"].get("accounts", 0) != int(not fresh)):
        raise LabError("unexpected frozen inventory")
    target = digest(json.dumps(report["plan"], separators=(",", ":")).encode())
    org, deployment, operation = unique(), unique(), unique()
    profile = {"version": 2, "deploymentID": deployment, "organizationID": org,
               "tenant": TENANT, "issuer": ISSUER, "publicSHA256": digest(json.dumps(PROFILE, separators=(",", ":")).encode()),
               "dashboardStream": unique(), "cliStream": unique(), "minimumEpoch": 1,
               "minimumKeyset": digest(b"fixture-keys"), "admissionWaitMS": 100}
    roles = ("identity", "network", "custodian")
    keys = {role: Ed25519PrivateKey.generate() for role in roles}
    trust = {role: {"operator": unique(), "publicKey": key.public_key().public_bytes_raw().hex()}
             for role, key in keys.items()}
    trust.update({"organizationID": org, "deploymentID": deployment, "clusterID": "fixture", "environment": "lab"})
    expiry = int(time.time()) + 1800
    plan = {"version": 1, "operation_id": op, "org_id": org, "deployment_id": deployment,
            "purpose": "principal-new" if fresh else "principal-existing", "tenant": TENANT, "issuer": ISSUER,
            "environment": trust["environment"], "cluster_id": trust["clusterID"],
            "source_sha256": digest(frozen), "target_sha256": target,
            "mapping_sha256": digest(b"fixture-map"), "permissions_sha256": digest(b"fixture-permissions"),
            "backup_sha256": digest(b"fixture-backup"), "review_sha256": report["approvalSHA256"],
            "principal_operation_id": None, "principal_review_sha256": None, "expires_s": expiry}

    def seal(prefix, plan, frozen):
        plan_file = save(prefix + "plan.json", plan)
        raw = Path(plan_file).read_bytes()
        packet = sql(clone, "SELECT encode(sha256(convert_to(convert_from(decode('" + raw.hex() +
                     "','hex'),'UTF8')::jsonb::text,'UTF8')),'hex')")
        common = {"operation_id": plan["operation_id"], "purpose": plan["purpose"], "review_sha256": plan["review_sha256"],
                  "packet_sha256": packet, "expires_s": expiry}
        signoffs, proofs = [], {}
        for role, state in zip(roles[:2], ("pending", "approved"), strict=True):
            signer = trust[role]["operator"]
            signoffs.append({**common, "operator_id": signer, "status": state,
                             "duty": role, "signed_ms": time.time_ns() // 1_000_000})
            domain = f"wave.migration.signoff.v1\0{role}\0{signer}\0".encode()
            proofs[role + "Signature"] = keys[role].sign(domain + sha256(frozen).digest() + raw).hex()
        receipt_file = save(prefix + "receipt.json", {**common, "status": "approved", "signoffs": signoffs})
        receipt = digest(Path(receipt_file).read_bytes())
        message = f"netbird-ha/readback/v1\0{digest(raw)}\0{receipt}".encode()
        handoff = {"planFile": plan_file, "receiptFile": receipt_file, **proofs,
                   "custodianSignature": keys["custodian"].sign(message).hex()}
        return handoff, receipt

    handoff, receipt = seal("", plan, frozen)
    config = {"dsnFile": dsn, "deploymentFile": save("deployment.json", profile), "operationID": operation,
              "principalReport": save("principal.json", frozen), "readbackFile": save("handoff.json", handoff),
              "mappingSHA256": plan["mapping_sha256"], "permissionsSHA256": plan["permissions_sha256"],
              "backupSHA256": plan["backup_sha256"], "expires": expiry}
    trust_file = save("trust.json", trust)
    predecessor = {k: config[k] for k in ("mappingSHA256", "permissionsSHA256", "backupSHA256", "readbackFile")}
    predecessor["operationID"] = op
    apply_prior = [*migrate, "apply", "-approval", report["approvalSHA256"]]
    denied = subprocess.run(apply_prior, check=False, capture_output=True, timeout=60)
    if denied.returncode != 1 or sql(clone, "SELECT to_regclass('authority_site') IS NULL") != "t":
        raise LabError("unsigned predecessor not rejected before DDL")
    signed = [*apply_prior, "-trust", trust_file, "-review", save("review.json", predecessor)]
    applied = checked_command(signed, "signed predecessor migration", timeout=90)
    if not json.loads(applied)["applied"] or sql(clone, "SELECT plan_sha256 FROM authority_site") != target:
        raise LabError("missing predecessor receipt")
    if not json.loads(checked_command(signed, "signed migration replay", timeout=60))["applied"]:
        raise LabError("missing migration receipt on replay")
    emit("v2_principal_apply", "PASS", fresh=fresh, unsigned_refused=True, signed_approved=True,
         plan_digest=True, replay=True)
    if seed_only:
        return
    tool = [str(upgrade.resolve(strict=True)), "-trust", trust_file, "-config"]
    base = [*tool, save("upgrade.json", config), "-action"]

    def refuse(label, args):
        result = subprocess.run(args, check=False, capture_output=True, timeout=60)
        if result.returncode != 1 or result.stdout or b"upgrade refused" not in result.stderr:
            raise LabError(f"{label} was not refused")

    refuse("missing status", [*base, "status"])
    for role in roles:
        altered = save(f"bad-{role}.json", {**handoff, role + "Signature": "00" * 64})
        bad = save(f"bad-upgrade-{role}.json", {**config, "readbackFile": altered})
        refuse(f"invalid {role} signature", [*tool, bad, "-action", "plan"])
    review = checked_command([*base, "plan"], "generation plan", timeout=60)
    data = json.loads(review)
    if (not review.endswith(b"\n") or data["previousApproval"] != report["approvalSHA256"]
            or data["readbackSHA256"] != receipt or data["database"] != report["database"]):
        raise LabError("review detached from predecessor")
    def sign(data):
        return {r: keys[r].sign(f"netbird-ha/upgrade/{r}/v2\0".encode() + data).hex() for r in roles[:2]}

    signatures = sign(review)
    apply = [*base, "apply", "-signatures"]
    swapped = save("swapped.json", {"identity": signatures["network"], "network": signatures["identity"]})
    refuse("swapped signers", [*apply, swapped])
    approved = [*apply, save("signatures.json", signatures)]
    sql(clone, "UPDATE users SET blocked=true")
    refuse("blocked sole owner", approved)
    sql(clone, "UPDATE users SET blocked=false")
    if sql(clone, "SELECT version,to_regclass('authority_deployment') IS NULL FROM authority_site") != "1|t":
        raise LabError("unexpected schema write before approved apply")
    # Unblocking the owner does not reverse a committed principal withdrawal.
    # A recovered account therefore requires its own fresh signed inventory.
    refuse("approval before withdrawal", approved)
    review = checked_command([*base, "plan"], "recovered generation plan", timeout=60)
    if json.loads(review)["inventorySHA256"] == data["inventorySHA256"]:
        raise LabError("the principal withdrawal fence unexpectedly disappeared")
    approved = [*apply, save("renewed.json", sign(review))]
    emit("v2_upgrade_review", "PASS", predecessor=True, invalid_signatures_refused=3, stale_refused=True,
         swapped_refused=True, blocked_owner_refused=True, schema_unchanged=True)
    expected = (digest(review) + "\n").encode()
    if checked_command(approved, "generation apply", timeout=60) != expected:
        raise LabError("unexpected apply receipt")
    if checked_command([*base, "status"], "generation status", timeout=60) != expected:
        raise LabError("uncertain commit")
    refuse("second apply", approved)
    state = sql(clone, """SELECT s.version, u.id, u.role, b.subject, d.review_sha256
        FROM authority_site s CROSS JOIN authority_deployment d CROSS JOIN authority_bindings b
        JOIN users u ON u.id=b.user_id AND u.account_id=b.account_id""")
    if state != f"2|{OWNER}|owner|{SUBJECT}|{digest(review)}":
        raise LabError("authority conversion did not preserve the existing owner")
    emit("v2_upgrade_apply", "PASS", version=2, preserved_owner=True, receipt_verified=True, replay_refused=True)
    if maintain is None:
        return
    operator = [str(maintain.resolve(strict=True)), "-dsn-file", dsn]
    export = [*operator, "-action", "export"]
    audit = checked_command(export, "audit export", timeout=60)
    entries = json.loads(audit)
    if (len(entries) != 1 or entries[0]["action"] != "deployment.upgrade" or entries[0]["sequence"] != 1
            or any(value.encode() in audit for value in (SUBJECT, OWNER, ISSUER))):
        raise LabError("unexpected audit entry")
    if json.loads(checked_command([*export, "-after", "1"], "audit cursor", timeout=60)):
        raise LabError("export repeated a delivered event")
    emit("v2_upgrade_export", "PASS", events=1, cursor_checked=True, pseudonymous=True)

    request = {"version": 2, "deploymentID": deployment, "operationID": unique(), "purpose": "disable",
               "actor": unique(), "accountID": TENANT, "userID": OWNER, "subject": SUBJECT, "role": "owner",
               "reasonSHA256": digest(b"fixture-custody"), "expires": expiry}
    change = [*operator, "-trust", trust_file, "-change"]

    def denied_change(label, cmd):
        result = subprocess.run(cmd, check=False, capture_output=True, timeout=60)
        if result.returncode != 1 or result.stdout or b"operation refused" not in result.stderr:
            raise LabError(f"{label} was not refused")

    denied_change("disable last owner", [*change, save("disable.json", request), "-action", "plan"])
    transfer = {**request, "operationID": unique(), "purpose": "transfer", "successor": unique()}
    command = [*change, save("transfer.json", transfer), "-action"]
    proposed = checked_command([*command, "plan"], "review ownership transfer", timeout=60)
    if json.loads(proposed)["predecessor"] != digest(review):
        raise LabError("unsigned maintenance predecessor")
    proof = {r: keys[r].sign(f"netbird-ha/maintenance/{r}/v2\0".encode() + proposed).hex() for r in roles[:2]}
    denied_change("absent successor", [*command, "apply", "-signatures", save("transfer-proof.json", proof)])
    denied_change("absent transfer receipt", [*command, "status"])
    if (sql(clone, """SELECT u.id FROM users u JOIN authority_bindings b ON b.user_id=u.id
            WHERE u.role='owner' AND b.approved_role='owner' AND NOT (u.blocked OR b.disabled)""") != OWNER
            or checked_command(export, "export after denied transfer", timeout=60) != audit):
        raise LabError("failed transfer altered ownership or audit")
    emit("v2_upgrade_custody", "PASS", disable_refused=True, signed_missing_successor_refused=True,
         owner_preserved=True, audit_preserved=True)

    if cutover is None:
        return
    # The clone retains the initialized topology used for the installer
    # regression. Its Redis peer here is a separate loopback-only process.
    table = "netbird_management_ha_deployment"
    current = sql(clone, f"SELECT authority_id, fingerprint FROM {table} WHERE singleton AND initialized")
    authority, previous = current.split("|")
    with marker_server(redis, authority) as (url, cache):
        service, target = management(save, dsn, config["deploymentFile"], url)
        cmd = [str(cutover.resolve(strict=True)), "-config", service, "-standalone", "-action"]
        frozen = checked_command([*cmd, "plan"], "HA plan", timeout=60)
        decision = frozen.decode().strip()
        if decision != framed("identity-cutover-v1", "fixture", authority, previous, target,
                              report["approvalSHA256"], cache):
            raise LabError("independent HA plan calculation disagreed")
        transfer_id = unique()
        rollover = {**plan, "operation_id": transfer_id, "purpose": "identity-cutover",
                    "source_sha256": previous, "target_sha256": target, "review_sha256": decision,
                    "principal_operation_id": op, "principal_review_sha256": report["approvalSHA256"]}
        attestations, _ = seal("ha-", rollover, frozen)
        custody = {**predecessor, "operationID": transfer_id, "readbackFile": save("ha-handoff.json", attestations)}
        signed_review = ["-trust", trust_file, "-review", save("ha-review.json", custody)]
        switch = [*cmd, "apply", "-approval", decision, "-peer-approval"]
        for name, options in (("missing signoff", [decision]), ("different peer", ["0" * 64, *signed_review])):
            rejected = subprocess.run([*switch, *options], capture_output=True, check=False, timeout=60)
            if rejected.returncode != 1 or rejected.stdout or b"transition refused" not in rejected.stderr:
                raise LabError(f"{name} did not fence HA transition")
        if current != sql(clone, f"SELECT authority_id,fingerprint FROM {table} WHERE singleton AND initialized"):
            raise LabError("unreviewed transition changed the deployment")
        for _ in range(2):
            confirmed = checked_command([*switch, decision, *signed_review], "signed HA apply", timeout=60)
            if confirmed != frozen:
                raise LabError("unexpected transition receipt")
        saved = sql(clone, f"""SELECT h.authority_id,h.fingerprint,t.previous,t.approval
            FROM {table} h JOIN authority_transition_v2 t ON t.target=h.fingerprint WHERE h.initialized""")
        if saved != f"{authority}|{target}|{previous}|{decision}":
            raise LabError("transition identifiers disagree")
        if sql(clone, "SELECT count(*) FROM authority_approvals WHERE purpose='identity-cutover'") != "1":
            raise LabError("missing approval evidence or duplicate cutover")
    emit("v2_signed_ha_cutover", "PASS", replay=True, independent_hosts=False, marker_preserved=True,
         independently_computed=True, missing_approval_refused=True, peer_disagreement_refused=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--principal", required=True, type=Path)
    parser.add_argument("--upgrade", type=Path)
    parser.add_argument("--maintain", type=Path)
    parser.add_argument("--cutover", type=Path)
    parser.add_argument("--redis", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--fresh", action="store_true", help="exercise a separate empty database through upgrade")
    mode.add_argument("--seed-only", action="store_true", help="seed the empty, disposable guest Management database")
    args = parser.parse_args()
    if args.seed_only and (args.upgrade or args.maintain or args.cutover or args.redis):
        parser.error("--seed-only requires only --principal")
    if not args.seed_only and args.upgrade is None:
        parser.error("provide --upgrade")
    if (args.fresh or args.seed_only) and args.cutover:
        parser.error("cutover requires an initialized deployment clone")
    if bool(args.cutover) != bool(args.redis) or args.cutover and not args.maintain:
        parser.error("use --cutover with --maintain and --redis")
    require_guest()
    os.umask(0o077)
    with (WORK / "fixture.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.fresh:
            database = fresh_database()
        elif args.seed_only:
            database = nullcontext(DATABASE)
        else:
            database = clone_for_review()
        with tempfile.TemporaryDirectory(dir=WORK) as temp, database as copy:
            exercise(args.principal, args.upgrade, args.maintain, args.cutover, args.redis, Path(temp), copy,
                     args.fresh or args.seed_only, args.seed_only)
