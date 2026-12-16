<!-- ISSUER_STATE.md|docs/ISSUER_STATE.md|rev 4.0.0 -->

# Operate a generation-two site

The public identity file remains version 1. The authority schema, private deployment and peer protocol use version 2. Management and Combined require an explicit deployment file and canonical unicast IP listener at startup. Earlier generations are inputs to offline review only. If any required service is missing, isolate the installation. There is no automatic downgrade.

## Choose a supported starting point

| Starting point | Required order |
| --- | --- |
| Empty primary | Plan a single approved owner with `newSite`. Include any approved initial users and diagnostic ICMP members in the same plan. Obtain principal-new signatures. Apply with `principal-migrate`. Upgrade the still-closed database. Start the readers and initialize the unbound HA identity under supervision. Do not manufacture an old HA marker. |
| Populated pre-conversion primary | Freeze all writers, review bindings and unresolved records, then run the signed principal-existing conversion. Upgrade the database. Transition a previously bound HA marker under its own signed operation. |
| Existing version-one authority | Preserve the original dry-run bytes, configuration digest and receipt. Obtain valid matching evidence from the issuer. Use `authority-upgrade` directly. Never replay the initial conversion or delete the old singleton. |
| Already version two | Inspect status using the original inputs and follow the coordinated peer-binding cutover below. Use signed maintenance for supported binding changes. The upgrader refuses another apply. A changed deployment digest or key set needs a separately engineered transition. |

A historical site with missing original report bytes, stale evidence that cannot be renewed for the same operation, a different primary identity, or an unsupported previous generation remains closed. Keep unresolved ownership, old credentials and cross-product approvals with the respective site owners.

## Coordinated cutover to peer-bound credentials

Version 4 requires a matching producer, clients, readers and Management binaries. Block admissions and stop every writer and reader before changing either database. Preserve the original signed upgrade report with its exact schema hash. Record the approved primary, restore point, digest of each new migration, role ownership and external stream floors. Reconcile every pending operation before proceeding.

* **Fresh deployment.** The reviewed authority upgrade already includes [scope_upgrade.sql](../management/server/issuerstate/scope_upgrade.sql). Install reader ACLs and both isolation scripts as described in the [reader procedure](../management/tools/issuer-sync/README.md).
* **Deployed version-two authority from release 3.** Confirm the original signed status using the original release offline. Confirm the reader upgrade, assigned reader roles and guarded triggers are present. In one offline transaction install [scope_upgrade.sql](../management/server/issuerstate/scope_upgrade.sql) as the authority schema owner and [scope_isolation.sql](../management/tools/issuer-sync/scope_isolation.sql) as the existing isolation function owner. For a dedicated primary with a protected local administrative socket, a reviewed script can use the following pattern. Replace the named roles with the recorded owners. Run with psql from the verified source root using `-X -1 -v ON_ERROR_STOP=1` and an explicit protected connection profile. Do not run either DDL fragment on its own while traffic is live.

```sql
SET LOCAL ROLE authority_owner;
\i management/server/issuerstate/scope_upgrade.sql
RESET ROLE;
SET LOCAL ROLE isolation_owner;
\i management/tools/issuer-sync/scope_isolation.sql
RESET ROLE;
```

The migration leaves prior receipts intact. It clears every prior lease deadline, marks affected rows dirty and advances each affected account serial once. Verify zero non-null lease deadlines and zero unresolved operations before reopening. Reconcile the consumer with the newly enrolled issuer at the reviewed minimum publication, stream and keyset. Verify both CLI and Dashboard heads are acknowledged and live. Require a fresh, peer-bound sign-in for each client. Do not reuse a session from before cutover. If verification fails, keep ingress blocked and recover all components from coordinated custody without rolling back independent stream floors or reviving withdrawn access.

## Withdrawal scope

The CLI assertion carries `peer_sha256`. Compute SHA-256 over the UTF-8 bytes of `netbird-ha/v1/resource-peer`, one zero byte and the raw 32-byte WireGuard public key. Encode the digest as 64 lowercase hex characters. The authenticated request must prove possession of the same key. A policy heartbeat can cover only a currently delivered map serial. A heartbeat overtaken by a newer map is skipped without advancing a deadline. A race after an offer requires a fresh stream.

A signed generation retirement including rotation, expiration, logout, signer loss or grant loss invalidates only leases committed under that exact token correlation and stream. The issuer follows a peer-bound CLI retirement with a second signed `peer_withdrawn` row immediately after the generation retirement. Its subject and expiration must match the retired generation. The generation event revision identifies the entitlement. The peer event revision equals its own stream cursor. The target is the peer digest. The `group_digest` field carries the retired token correlation and `horizon_ms` carries its positive original expiration. Both rows carry `complete=false`. A receipt for the generation must agree with the peer and subject. Admission need never have occurred. This event cannot disable a later login to the same key.

A separate administrative `peer_withdrawn` row has a null digest field and a zero horizon. It remains a durable peer fence. An unknown administrative peer or an inconsistent tagged pair blocks import. A signer withdrawal targets only its exact key ID digest. The event preserves the signed application scope. The local fence uses the separate signer category so that unrelated sponsored credentials remain valid. Registry and grant notices remain auditable. Their producer emits terminal rows for the affected generations. Only an explicit application suspension or organization disablement stops the whole scope. Resource withdrawal applies to its own proxy scope.

## Freeze and verify

1. Use PostgreSQL 17.11 or later. Follow the [database controls](IDENTITY_CUTOVER.md), including separate login roles, verified server identities, private schema ownership and durable synchronous commits. Revoke public schema creation and keep untrusted roles out of the search path. Use a protected local socket or a single DNS endpoint with `sslmode=verify-full`. No fallback host. Do not place secrets in command arguments.
2. Stop both writers and readers. Block the previous service generation from restarting, remove public ingress and preserve existing tunnel keys and deployment identity. Record primary, event store, optional access store, Redis logical database, current deployment markers and backup recovery point. Rehearse an isolated restore. A replicated hypervisor alone cannot establish independent failure domains.
3. Keep root-owned editable inputs in `/etc/netbird-ha`. Private owner directories use 0700, files 0600. Keep service policy in a root-owned 0750 directory, with root-owned 0640 files and a dedicated service group. Install each private runtime key under its dedicated service UID as 0400 or 0600. Root may own a secret if its reader can open it. The secret reader accepts only root or the effective UID and requires a single regular file. A service-owned file cannot supply administrative policy. Release approval keys stay offline. Use canonical absolute paths. Do not use symlinks, hard-linked secrets, shared service keys or environment overrides. Store the offline records under `/var/lib/netbird-ha/migration`, outside the release directory, and restrict them to custodians.
4. Prepare `/etc/netbird-ha/deployment.json`. Add `server.deploymentFile` to Combined or `DeploymentFile` to standalone Management. Leave `server.identity` or `Identity` unchanged. Use a new nonzero UUID for each stream, organization and deployment.

```json
{
  "version": 2,
  "deploymentID": "670bf997-5afd-4d85-a003-987d26a8e252",
  "organizationID": "14134882-359c-4ea2-8daf-b2067a5340fe",
  "tenant": "site-one",
  "issuer": "https://auth.example",
  "publicSHA256": "REPLACE_WITH_PUBLIC_PROFILE_DIGEST",
  "dashboardStream": "8d62f873-402b-40a6-9a45-22d04c0cb29d",
  "cliStream": "9d019d31-7037-4c60-b46f-827d4277f522",
  "minimumEpoch": 1,
  "minimumKeyset": "REPLACE_WITH_CURRENT_KEYSET_SHA256",
  "admissionWaitMS": 1500
}
```

The public hash is SHA-256 of `json.Marshal` of the validated ten-field `shared/auth/jwt.Profile` value in Go declaration order, without LF. Hash the private deployment and optional files over the original bytes instead. The configured revision wait is 0–3000 ms. A positive value also enables the separately bounded read-only publication wait described below. It never extends a deadline. Optional protected path and digest pairs are `resourceFile/resourceSHA256` and `credentialFile/credentialSHA256`. For co-location in separate guests, require all three [placement inputs](../infrastructure_files/native/placement.md) including the runtime witness. A witness is valid for at most five seconds.

## Approve exact bytes

Set up `/etc/netbird-ha/reviewers.json` independently. Its exact fields are `identity`, `network`, `custodian`, `organizationID`, `deploymentID`, `environment` and `clusterID`. Each reviewer entry contains a distinct `operator` UUID and `publicKey`, the raw Ed25519 public key in lowercase hex. Match the cluster ID in HA. The executor must not possess any reviewer private key. Public key inventory, freshness, revocation and independent custody remain operational responsibilities.

Follow [principal-migrate](../management/tools/principal-migrate/README.md) to generate two byte-identical protected plans. Preserve the original bytes, including the final newline. The report reader has a 16 MiB limit. Protect smaller runtime profiles separately under the 1 MiB limit. In `principal-review.json` supply `operationID`, `mappingSHA256`, `permissionsSHA256`, `backupSHA256` and `readbackFile`. The latter points to protected JSON containing `planFile`, `receiptFile`, `identitySignature`, `networkSignature` and `custodianSignature`. Signatures are lowercase Ed25519 hex. The signed review covers the raw 32-byte SHA-256 of the complete report including its LF, plus the exact private decision packet. The embedded approval hash covers the principal report without LF and with the approval field empty. The target hash covers the Go plan value alone. PostgreSQL computes the packet hash from its JSONB text representation. These values are not interchangeable.

Obtain the two current duty records from the independently administered service. A custodian must check the readback, identities, cluster, trust, action, predecessor, expiry and backup, then authenticate the offline handoff. The custodian signs ASCII `netbird-ha/readback/v1`, NUL, lowercase hash of the plan file, NUL, lowercase hash of the receipt file. See [the verifier](../management/server/deployment/approval.go) for the exact transcript and shape. The verifier expects the approved two-entry readback with one historical pending vote and one completing vote. An overall pending or altered result fails. No service has cross-owner database credentials.

## Apply in order

After the initial signed conversion, prepare `upgrade.json` with `dsnFile`, `deploymentFile`, a fresh `operationID`, `principalReport`, `readbackFile`, `mappingSHA256`, `permissionsSHA256`, `backupSHA256` and `expires` in whole UTC seconds, within 24 hours. Keep the issuer readback and original principal evidence unchanged. Independent operators recompute the plan on frozen storage. Sign the exact plan including LF prefixed with `netbird-ha/upgrade/identity/v2` or `netbird-ha/upgrade/network/v2` and one NUL. Store signatures in `upgrade-signatures.json` as `identity` and `network`.

```sh
umask 077
cd /var/lib/netbird-ha/migration
authority-upgrade -config "$PWD/upgrade.json" -trust /etc/netbird-ha/reviewers.json -action plan > upgrade.review
# Stop for independent comparison and both signatures.
authority-upgrade -config "$PWD/upgrade.json" -trust /etc/netbird-ha/reviewers.json -action apply -signatures "$PWD/upgrade-signatures.json"
authority-upgrade -config "$PWD/upgrade.json" -trust /etc/netbird-ha/reviewers.json -action status
```

The serializable upgrade preserves ownership, previous evidence, key floors and account references, withdraws pre-transition grants and marks groups for reconciliation. A missing owner, pending admission, changed inventory or invalid signature blocks conversion. For an existing HA deployment, follow the [cutover commands](IDENTITY_CUTOVER.md) with a separate `identity-cutover` plan bound to the old and new fingerprints. Its predecessor is the principal-existing operation and embedded approval. Retain the Redis marker and stable transport identity. After an ambiguous commit inspect the exact recorded operation before any retry.

## Activate, observe and recover

1. Supervise a closed-ingress Management startup to check the key publication. A first startup may persist a verified minimum key epoch and then refuse service until the streams catch up. Keep traffic isolated. Install and initialize separate [issuer readers](../management/tools/issuer-sync/README.md), then revoke initialization privileges. Never use the database owner as a reader. Check the signed source, minimum epoch and digest, committed cursor, acknowledged cursor, scope, time uncertainty and head expiry on every arm.
2. Start Management on one arm, verify exact identity, then start the second arm and repeat peer, route and failure checks. Reauthenticate old peers. A current Dashboard assertion cannot renew a CLI lease. A policy heartbeat can advance only the short authorization window inside the existing peer deadline. A disconnected observer, stale reader or failed group check must close affected admission.
3. After any restore compare the external floor with the durable stream, snapshot, owner and immutable withdrawal records. Quarantine on a mismatch. Retire all unprovable grants. Restore the latest coherent generation across all stores or require fresh enrollment. No tool here replaces an external monotonic anchor or reconciles split restores automatically.
4. Keep the management-only deployment independent of optional credentials. An authorized service identity can perform a narrow reviewed operation. Use the [separate credential gateway](../management/server/workload/README.md) for explicitly approved families. Do not map a machine grant onto a human peer. A resource service needs an independently commissioned listener and protected backend. Use the [resident proxy and roster procedure](../proxy/README.md). Never bypass the live lease check to bring up an ephemeral proxy.

## Startup and publication timing

Before starting any listener, Management requires an exact enrolled site and both live, acknowledged streams in one observation. Bootstrap lock acquisition and schema work have separate limits of 45 seconds and two minutes. After key verification, startup can retry a full readiness check for up to ten seconds so that an in-progress reader transaction can finish. No signed deadline moves.

A fresh, verified human JWT can arrive before its publication checkpoint. With a nonzero `admissionWaitMS`, each process permits up to 16 concurrent read-only publication checks. It checks the expected audience, stream and per-token generation. Waiting ends at the earliest of caller cancellation, JWT expiration, 15 seconds from issuance or 12 seconds from first observation. An explicitly retired, incomplete or mismatched generation fails closed. After a wait, Management verifies the token again and still applies the configured revision budget and all admission checks. The wait creates no user, peer, grant or reservation. Zero disables publication waiting. Preserve the original operation journal on an ambiguous result. Never retry a mutation to resolve an unknown outcome.

For offline operation keep the standalone geolocation update switch disabled and set Combined `server.disableGeoliteUpdate` to `true`. Keep exactly one matching, nonempty pair of `GeoLite2-City_YYYYMMDD.mmdb` and `geonames_YYYYMMDD.db` in its protected data directory. With neither installed, the server starts only if no location posture check exists. Location policy creation requires an installed pair on every arm. Partial, mismatched, symlinked or unreadable installations fail startup. Metrics listen only on IPv4 loopback. Management does not open a second legacy RPC socket.

## Offline changes and local evidence

Use `authority-maintain -dsn-file /etc/netbird-ha/db/primary.dsn -trust /etc/netbird-ha/reviewers.json -change /var/lib/netbird-ha/migration/change.json -action plan`. The request includes `version` 2, `deploymentID`, `operationID`, `purpose`, `actor`, `accountID`, `userID`, `subject`, current `role`, `reasonSHA256` and `expires`. The actor must be independent from reviewers. Review the returned binding inventory digest, prior operation, deployment digest and reason. Sign the same bytes including LF with prefixes `netbird-ha/maintenance/identity/v2` and `netbird-ha/maintenance/network/v2`, followed by NUL. Apply with `-action apply -signatures /var/lib/netbird-ha/migration/maintenance-signatures.json` and confirm with `-action status` using the unchanged request.

- `append` binds an existing unprivileged local user. Changes by email or automatic directory provisioning are unsupported.
- `transfer` needs an active same-account `successor` subject. It moves the owner role and reduces the previous owner to admin. Confirm the resulting owner and review all dependent routes.
- `disable` and `tombstone` require a non-owner. A tombstone blocks reuse. There is no re-enable shortcut.
- `abandon` needs `pending` set to the original operation UUID, an elapsed deadline and proven absence of the peer. Keep ambiguous states fenced.

Export the next page with `authority-maintain -action export -dsn-file /etc/netbird-ha/db/primary.dsn -after 0`. Keep the page and its digest protected, retain order and advance only after custody confirmation. The local transactional log covers peer receipt transitions, upgrade and maintenance. Local admission, cross-service evidence and remote custody are separate. No remote audit protocol or destructive retention process is enabled here.

## Review the public boundary

Run `python3 infrastructure_files/native/export_boundary.py --config /etc/netbird-ha/export.json --output /var/lib/netbird-ha/review/A` on the frozen arm. The output directory must be new. Use the [synthetic guest fixture](../infrastructure_files/native/test_export_boundary.py) to see the exact inputs and filenames. Supply independent public profile pins and evidence, measured binaries, unit and static manifest, an approved release profile, literal numeric service addresses and root-owned source and effective files. The exporter re-renders the edge, checks exact inputs and emits only the five public files and `boundary.json`. The public CA reference stays a path. Do not resolve it on the receiving system. The default export allows humans only. Every private credential scope needs its own independently reviewed activation record and both arms. An unsigned export grants no access.

The package and source checks, human authentication, Linux packet test, live credential operations, reader import, application proof and rollout are separate acceptance steps. Review [the evidence](QUALIFICATION-261215-v2.md) before making any operational decision.
