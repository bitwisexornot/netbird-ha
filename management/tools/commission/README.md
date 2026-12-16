<!-- README.md|management/tools/commission/README.md|rev 4.1.0 -->
# Fresh site commissioning

Start with empty, dedicated databases. Set `eventDSNFile` to the separate event writer secret. If access logs have their own database, set `accessLogDSNFile` to the corresponding protected provisioning secret. Otherwise leave that field out and use the primary for access logs. Keep all three endpoints consistent with the runtime HA file. Store every maintenance secret offline after commissioning. Each service uses its own restricted database credentials.

The reviewed plan binds the selected stores and their current database identities. The tool creates the current tables and peer uniqueness indexes directly. Management verifies the signed site receipt, peer constraints, event and access tables on startup and refuses missing state. The online service cannot convert an older database. Only `status` confirms a completed deployment after response loss.

Use the offline `netbranch-commission` executable against one empty PostgreSQL writer. Management, the issuer readers and all other writers must be stopped. Run as the protected configuration owner. Provide a private PostgreSQL DSN file (mode 0600) with a single host, user, database, TLS hostname verification and CA path, or use an authenticated local socket. The deployment profile, public identity profile, issuer trust and approver keys must be supplied out of band. Keep the configuration directory owned by root and unavailable to untrusted writers.

One authority and one tenant can contain several isolated accounts. Each subject is a canonical nonzero UUID assigned to exactly one account and stored unchanged as the local user ID. Membership in an account confers no host role. The owner does not automatically receive host-admin.

An example policy follows. Replace the operation, expiry, subjects and OS users before signing. An empty SSH or VNC list disables creation of that policy. ICMP is an explicit grant across members of the account's All group. Temporary browser peers do not join that group.

```json
{
  "deploymentFile": "/etc/netbranch/deployment.json",
  "dsnFile": "/etc/netbranch/commissioning/primary.dsn",
  "eventDSNFile": "/etc/netbranch/commissioning/events-admin.dsn",
  "operationID": "554d7377-bb48-49e9-b26b-b4831536f9fb",
  "expires": 0,
  "accounts": [{
    "id": "site",
    "owner": "605eef3a-2192-4d9f-8b90-caeb86213ea9",
    "users": ["68e02930-78e8-4cd6-9c69-e1a6dbc5eb14"],
    "sshUsers": ["operator"],
    "vncUsers": ["operator"],
    "icmp": false
  }]
}
```

Set expires to a UTC Unix second less than a day ahead. The trust file binds the deploymentID, organizationID, environment and clusterID to distinct identity, network and custodian reviewers. Each reviewer object has an operator UUID and a lowercase hexadecimal Ed25519 publicKey. Compare the deployment profile, public trust profile, schema, server identity and account assignments independently before approving.

```sh
umask 077
cd /etc/netbranch/commissioning
netbranch-commission -action plan -config "$PWD/site.json" -trust "$PWD/trust.json" > plan.json
# Collect approvals independently, then place the protected signatures.json here.
netbranch-commission -action apply -config "$PWD/site.json" -trust "$PWD/trust.json" -signatures "$PWD/signatures.json"
netbranch-commission -action status -config "$PWD/site.json" -trust "$PWD/trust.json"
```

Each reviewer signs the ASCII bytes `netbranch/commission/` followed by their duty name (identity, network or custodian), one NUL byte, then the exact plan file including its final newline. The signatures file is a JSON object keyed by those three duty names with lowercase hexadecimal Ed25519 signatures. Never supply reviewer private keys to the installer. Apply verifies the same database identity, configuration, schema and expiration under a PostgreSQL advisory lock. It creates base tables first, then commits account seeding, deployment pins, host policies, authority tables and audit recording in one serializable transaction. On a lost reply, compare the status output to the approved plan SHA-256. An installed site cannot be replaced by running the command again.

Follow the [reader enrollment instructions](../issuer-sync/README.md) to bind each stream. Give Management access to its application tables, the read-only stream projection and the reserved host-admin projection. Keep commissioning and reviewer material offline. Do not start Management until the enrolled Dashboard and CLI streams are both current.

## Host access

The issuer sends a separate signed generation event for a host administrator immediately after Dashboard issuance. The host-admin group in a policy is resolved to those current generations and their active CLI peers. Group labels in a token, an account role and the old SSH switch cannot authorize a host. No general peer-create or rule-create grant is required for a scoped browser session. Grant only the intended local OS names. Browser SSH and VNC require the corresponding enabled policy, the destination server flag, a Linux target in the same account and a live generation. Browser VNC also requires a fresh page-local X25519 session key. Removing a host grant withdraws its temporary peers and map credentials without ending ordinary CLI enrollment.

## First start and recovery checks

Run these queries on the writer from a restricted administrative console. Use a file-backed service entry for database connection details. Keep query output in the site's private qualification record. Do not collect access tokens, TLS private keys or DSNs.

```sql
SELECT audience, cursor, acknowledged, blocked, fault,
       deadline - clock_timestamp() AS time_left
FROM issuer_scope ORDER BY audience;
SELECT audience, cursor FROM issuer_live_scope ORDER BY audience;
SELECT account_id, count(*) AS dashboard_grants
FROM authority_host_grants GROUP BY account_id;
SELECT account_id, count(*) AS ephemeral_peers
FROM authority_current_browser GROUP BY account_id;
```

The two human streams must each show an acknowledged, current, positive cursor. A blocked stream needs a fresh verified observation. A latched fault requires reconciliation against an independently held checkpoint. Do not clear a fault by editing database values. If a reader cannot connect, check the specific database CONNECT grant, the matching hostssl rule and source IP, the separate service UID and file ownership, PostgreSQL role membership and both leaf pins. Verify the application writer fingerprint, clock synchronization and live stream deadlines again after the loss or restart of an arm.

For CPU-constrained emulation, measure PostgreSQL planning time separately from execution time. The isolated qualification writer used `jit=off`, `join_collapse_limit=1`, `from_collapse_limit=1` and `plan_cache_mode=force_generic_plan`. These are laboratory choices. Evaluate production cardinalities, application queries and plan stability before using them on other databases. Do not increase token or checkpoint lifetime to compensate for slow queries.
