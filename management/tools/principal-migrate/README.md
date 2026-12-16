<!-- README.md|management/tools/principal-migrate/README.md|rev 2.0.0 -->

# Approve a Management principal migration

This is a one-time offline PostgreSQL conversion. The site administrator verifies the association between each existing local ID and a UUID issued by the third party vendor. Neither matching names nor a successful first sign-in establishes ownership. One database holds one tenant and issuer. A subject or user ID cannot be bound twice, even across accounts. Local roles, policies and peer associations remain local.

## Prepare a maintenance window

1. Stop every Management writer, disable automatic restarts and preserve a tested database backup, encrypted settings, server keys, the previous build and its configuration. Use a protected administrative host. Leave the independent directory in service for identity review.
2. Use PostgreSQL 17.11 or newer. Use the database owner already authorized for Management schema migrations. The tool acquires the same session advisory lock as HA bootstrap. Direct access to PostgreSQL is required, without a transaction-pooling proxy. An existing database needs the fork's current stock schema. Only an explicit empty `newSite` initializes stock tables.
3. Build from the repository root with `go build -mod=readonly -p 8 -o principal-migrate ./management/tools/principal-migrate`. Run the binary on Linux as root. The application itself does not create bindings or implicitly run this conversion.
4. Use a root-owned `0700` directory such as `/etc/netbird-ha/migration`. Create separate root-owned, single-link regular files with mode `0600` for `plan.json` and `management.dsn`. Use absolute paths and avoid symbolic links. The DSN must select the same Management database, user and schema as the deployed service. For remote connections require `sslmode=verify-full` with the exact database DNS name and a trusted `sslrootcert` file. A reviewed local Unix socket is also supported. Do not supply passwords on the command line or through environment variables.
5. Keep plan output and approvals under equivalent controls in `/var/lib/netbird-ha/migration`. It contains principal identifiers, operational metadata and group names. Never attach the inventory or DSN to a public report. The migration log contains digests and counts. The owner must retain the reviewed plan and sign-off separately.

## Choose exactly one plan

For an existing deployment, obtain the old issuer from the verified historical configuration and check the target UUID with the independent administrator. An initial plan with empty arrays reports inventory and exits unsuccessfully until every required association is resolved. The local `userID` is the retained old ID. Preserve the current role exactly, including for suspended and pending users. Service users stay outside bearer bindings.

```json
{
  "version": 1,
  "dsnFile": "/etc/netbird-ha/migration/management.dsn",
  "operationID": "8094e195-1e44-4114-b91d-cc79bb19592e",
  "tenant": "example-site",
  "issuer": "https://auth.example",
  "bindings": [
    {
      "accountID": "existing-account-id",
      "userID": "existing-owner-id",
      "oldIssuer": "https://legacy.example",
      "subject": "2a86735f-bf0c-4d9c-af8e-0491f717acf1",
      "role": "owner"
    }
  ],
  "groups": [
    {
      "accountID": "existing-account-id",
      "label": "Engineering",
      "groupID": "existing-jwt-group-id"
    }
  ],
  "deleted": []
}
```

The database cannot reconstruct removed directory entries. Review independent deletion records. Include available tombstones in `deleted` as objects with `accountID`, `oldIssuer` and `userID`. These are inventory only. The administrator must investigate any missing, reused, suspended or cross-account identity before approval. An invitation, PAT or setup key does not establish ownership. The report lists invitations, identifiers and expiry of personal access tokens, setup-key usage, group origins and peer associations without including their secrets. Existing issued credentials are not converted into new admission grants.

On a new, empty database choose an explicit local account ID, local owner ID and approved directory subject. Generate your own operation UUID once before planning. The example values here are placeholders. The owner is provisioned before login and no permissive all-to-all policy is installed.

```json
{
  "version": 1,
  "dsnFile": "/etc/netbird-ha/migration/management.dsn",
  "operationID": "3cc11f43-2a28-4889-88b4-73d2613be77b",
  "tenant": "example-site",
  "issuer": "https://auth.example",
  "newSite": {
    "accountID": "new-account-id",
    "userID": "new-owner-id",
    "subject": "2a86735f-bf0c-4d9c-af8e-0491f717acf1"
  },
  "bindings": [],
  "groups": []
}
```

### Enroll additional people at first installation

On an empty site only, the same plan can include up to 128 additional reviewed identities as ordinary users. The `newSite` record remains the sole owner. The following two optional fields sit beside `newSite`. Each account ID must match the owner's account. The local user IDs and issuer subject UUIDs must be unique, including against the owner. Supply no other role or issuer in a new binding.

```json
{
  "initialUsers": [
    {"accountID": "new-account-id", "userID": "engineer-site-a", "subject": "73955187-c4c5-47b4-aafc-ae634ce47348"}
  ],
  "icmpMembers": ["new-owner-id", "engineer-site-a"]
}
```

Omit `icmpMembers` for a site without an initial traffic policy. A list of at least two distinct enrolled local IDs creates one manual group named **Commissioned ICMP** with one bidirectional ICMP rule scoped to that group. The named users' enrolled peers inherit this membership, including future peers. Keep this in mind when approving the list. The rule conveys no route, forwarding, TCP, UDP or administrative access. Remove the policy through a reviewed Management operation when commissioning ends. The installer never adds the All group to the policy.

Compare both lists, every ID, group scope and intended policy with the signed dry run. The approval digest binds both lists. A role change after commissioning requires separately reviewed maintenance. Management refuses local role drift at sign-in. A new grant cannot correct a mismatched local binding.

## Review, apply and recover

Run the following with a restrictive umask in a root shell. Check the database and schema identity, every row, every target mapping and `blockers` in the protected report. The digest ties the reviewed configuration to the ordered inventory and database. It is an integrity check. Independent owner approval is an operational requirement.

```sh
umask 077
install -d -o root -g root -m 0700 /var/lib/netbird-ha/migration
./principal-migrate -config /etc/netbird-ha/migration/plan.json -action plan \
  > /var/lib/netbird-ha/migration/review.json
```

First collect [independent signoffs and the custodian readback](../../../docs/ISSUER_STATE.md) for the exact dry run. After sign-off, substitute the exact approved `approvalSHA256`. Do not generate approval automatically from a fresh plan.

```sh
./principal-migrate -config /etc/netbird-ha/migration/plan.json -action apply \
  -trust /etc/netbird-ha/reviewers.json -review /var/lib/netbird-ha/migration/principal-review.json \
  -approval APPROVED_64_CHARACTER_LOWERCASE_SHA256 \
  > /var/lib/netbird-ha/migration/receipt.json
```

Apply rechecks the approved inventory under locks and inserts the schema, bindings and receipt within one serializable transaction. For new sites, initialization of stock Management tables precedes this transaction. An interrupted bootstrap may leave empty stock tables. Rerunning the same approved command reads the existing receipt and checks the original bindings and reviewed map. A changed inventory or approval requires investigation. Never switch operation IDs to clear an uncertain outcome.

Compare `beforeCounts` and `afterCounts`, verify the local owner and test a real signed Dashboard request before allowing traffic. Both Management nodes must agree on tenant, issuer, database and signing publication. Existing peers require fresh authenticated enrollment with their original keys. Reject a peer missing an established key until its owner completes a separately reviewed replacement procedure. Never silently regenerate keys.

The conversion is forward-only. Before any new admissions, rollback requires restoring the complete pre-conversion snapshot and previous binary/configuration set with all writers stopped. After admission, restoring an older database can resurrect withdrawn leases, previously used operations or obsolete signing epochs. Isolate the site, reconcile every post-backup admission and withdrawal, and re-establish the trusted signing high-water mark before exposing it again. Do not drop individual authority tables, edit receipt outcomes or lower epochs.

## Group and lease policy

- Map only existing, unambiguous `jwt` groups by ID and exact approved label. Review directory origin collisions and renames outside Management. Set `JWTGroupsEnabled`, `JWTGroupsClaimName` to `groups`, and `JWTAllowGroups` to reviewed labels. An empty allow-list imposes no group gate. Otherwise at least one allowed label is required. Enable `GroupsPropagationEnabled` where peer membership is controlled by these groups. Keep local manual and system groups independent.
- Unknown labels cannot create groups. A signed empty set removes managed contributions. With group synchronization enabled, 64 labels are ambiguous at the cap and deny admission. Conflicting assertions with equal issue seconds also deny expansion. A newer, unambiguous assertion is required. Disabling a previously active group policy, renaming a group or changing the approved map requires controlled offline review. This one-time converter does not implement ongoing provisioning or map changes.
- A user lease is bounded by signed expiry, the configured interval from token issue, local peer expiry and local suspension. PostgreSQL triggers retire pending operations and committed leases on a local account reassignment, block, approval-state change, role change, service-user conversion or binding disablement. Restoring the previous status requires a fresh assertion issued after the fence, even if the entire change occurred between sweeps. The triggers run with the writer's permissions. Do not grant runtime roles permission to disable them. Reconnect is read-only. A fresh CLI assertion with a later issue second authorizes extension. The PostgreSQL reservation, committed receipt, lease and withdrawal fence survive node changes. An unresolved pending operation grants no new access. Preserve its UUID and inspect the authenticated outcome. The sealed `ReceiptStatus` RPC accepts proof of the original peer key plus the operation UUID and kind (`register` or `extend`). It returns only the current committed deadline. An unknown operation, a foreign key, a superseded revision, a pending operation and a withdrawn lease all withhold a positive result. Reading a receipt cannot create or renew a lease. If it never committed, keep enrollment closed until the operator reconciles or withdraws it. There is no automatic retry with a new UUID.
- Live peer visibility is checked when building PostgreSQL network maps. The periodic sweep advances the account revision and retains a pending notification until a refresh is scheduled. A notification is not proof of endpoint teardown. No offline validator learns of an external factor or grant change before expiry without a separate authenticated revocation channel.

## Disposable QEMU checks

Use the Debian Trixie full-system guest procedure from the repository contribution guide. Compile `go test -mod=readonly -p 8 -c -o authority.test ./management/server/authority`. Run `./authority.test -test.v -test.run '^TestAuthority' -authority-test-dsn-file /absolute/path/to/management.dsn` only in the disposable guest. The database role needs permission to create and drop a random isolated test schema. Exercise both fresh-site and existing-site plans separately against disposable databases. Verify wrong approval, drift, missing owner, duplicate subject, cross-account binding and exact replay. Retain only sanitized case results outside the guest.

For a live protocol check, build `./tests/integration/guest/revisionpeer` and run it inside the same QEMU guest. Supply two protected root-owned `0600` synthetic CLI bearer files from the authorized guest signer, for the same bound subject and increasing issue and expiry seconds. Only the guest loopback Management endpoint is accepted. This probe uses disposable WireGuard, SSH and peer-auth keys. It exercises sealed enrollment, authenticated receipt recovery, foreign-key and stale-revision rejection, intent conflicts, reconnect, extension, sync and logout. It does not measure data-plane traffic.

```sh
./revisionpeer -address 127.0.0.1:18080 \
  -first /var/lib/netbird-ha-lab/first.jwt \
  -second /var/lib/netbird-ha-lab/second.jwt
```
