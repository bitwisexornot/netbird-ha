<!-- IDENTITY_CUTOVER.md|docs/IDENTITY_CUTOVER.md|rev 4.0.0 -->

# Commission or replace a Management authority

Read [the signed migration order](ISSUER_STATE.md) before using these commands. Apply requires protected reviewer keys and the corresponding countersigned receipt. For generation two run the authority upgrade before switching an existing HA marker.

This is an offline protocol change. Assign a network owner, database owner and independent identity approver. Store their dated signatures over the plan digests and restoration inventory separately. A digest detects changes. It cannot identify an approver. Neither installer activation nor a server restart authorizes a migration.

## Database and trust

Prepare PostgreSQL 17.11 or later with two dedicated UTF-8 databases. For example, provision `netbird` owned by `netbird_main` and `netbird_events` owned by `netbird_events`. Restrict these logins to their database and application schema. They need schema and table rights for supported migrations. Deny cluster administration, role creation, replication, database creation and bypass of access policies. Revoke general public schema creation. Use `READ COMMITTED` by default. The conversion tools open their own stronger transactions and require a direct writable primary. Never point them at a replica or a transaction pooler.

Use `password_encryption = 'scram-sha-256'` and rotate any old password verifiers. Enable TLS with a server certificate whose DNS SAN covers the actual private host. Limit the listener and firewall to the two private backend addresses, backup networks and approved maintenance sources. For example, with an application subnet reserved exclusively for these roles, use the following entries ahead of general matching rules. Tighten these to individual IPs at a real site.

```text
hostssl netbird        netbird_main   192.0.2.16/28 scram-sha-256
hostssl netbird_events netbird_events 192.0.2.16/28 scram-sha-256
host    netbird        all            0.0.0.0/0     reject
host    netbird_events all            0.0.0.0/0     reject
host    netbird        all            ::/0          reject
host    netbird_events all            ::/0          reject
```

Rotate the host and client trust chains under separate custody from the vendor HTTPS service. Configure `sslmode` as `verify-full` and `sslrootcert` in the [preflight JSON](../infrastructure_files/native/postgresql.example.json) and in **both** service DSNs. Use matching pgpass host, port, database and user entries. For example, the two one-line DSN files contain these respective forms.

```text
host=pg.example port=5432 dbname=netbird user=netbird_main sslmode=verify-full sslrootcert=/etc/netbird-ha/postgresql-ca.pem passfile=/etc/netbird-ha/secrets/postgresql.pgpass
host=pg.example port=5432 dbname=netbird_events user=netbird_events sslmode=verify-full sslrootcert=/etc/netbird-ha/postgresql-ca.pem passfile=/etc/netbird-ha/secrets/postgresql.pgpass
```

Before enabling the service, verify both roles against the private endpoint and query `pg_stat_ssl` joined to `pg_stat_activity`. A different hostname or unrelated CA must be rejected. Keep the root preflight passfile separate from the service passfile. The [permissions table](../infrastructure_files/native/INSTALLER.md) gives exact owners and modes. An existing third identity database is an offline historical asset. The installer expects only `management` and `events`.

Use one persistent Redis deployment for the configured logical authority. Use an ACL and authenticated TLS for remote access, durable writes and `noeviction`. Restrict the management Redis credential to the deployed namespace and required commands. Do not remove its marker or repoint DNS to an empty cache. Signal keeps its own protected file, credentials and namespace. Test recovery of both namespaces from a matched snapshot.

## Topologies

| Layout | Node A | Node B | Shared invariants |
| --- | --- | --- | --- |
| Single host | [Combined YAML](../combined/config.yaml.example), local protected edge and private database references | None | Keep PostgreSQL, activity and Redis persistent even for one replica. |
| Combined pair | Install the same release and enroll A's listener, private health and Signal profile | Install the same release with B's local listener and Signal profile | Same public name, tenant, origins, certificate roots, portal policy, database targets, cluster, signing keys and Redis authority. Use distinct Signal node identities. |
| Standalone pair | [Management JSON](../infrastructure_files/native/management.example.json), independent Signal process, enrolled Relay | Private B listener, separate Signal process and health checks | Use the same profile and [HA references](../infrastructure_files/native/management-ha.example.yaml). Route gRPC to Management, Signal to its own pool. Announce only reachable Relay and STUN addresses. |

The direct HTTP examples are valid only across trusted local loopback. Terminate the public connection at the [TLS gateway](../infrastructure_files/native/dashboard/README.md). Require a verified private TLS hop for separated hosts. For the example Combined backend, permit loopback TCP 18080 and 19000, fence metrics TCP 19090 and approve or remap UDP 13478 for STUN. Public traffic uses the enrolled TLS DNS names on TCP 443. Permit the configured Relay, TURN and dynamic UDP ranges only for the services in use. Publish each routable endpoint independently. Identify which firewall owns each interface before installing a second overlay.

Configure ordered systemd dependencies using the installed unit names. Start network and time synchronization, PostgreSQL, Redis and trust provisioning before Management. Require the backing files and fail closed on missing secrets. Start Signal with a valid peer verification policy, then Relay, private Traefik and the static browser origin. Open the public gateway only after backend and vendor readiness. Disable logging of request bodies, query strings with credentials, authorization and cookie headers, portal responses and private configuration. Back up approved digests and redacted audit records separately.

## Order of operations

1. Compare the fresh package, notices, all pinned input hashes and the independently approved vendor origins with the release inventory. Provision working DNS, clocks and public trust. Validate the two portal audience assignments independently. Verify that all old clients are excluded from ingress. Schedule a bounded window and an abort time with the site owner.
2. On upgrade, hold admissions, stop both Management writers and all old portal callbacks, disable restarts and drain outstanding identity operations. Isolate any older management host at the database and ingress. Capture a consistent snapshot of Management, activity, separate access logs, Redis markers, principal inventory, network serials, encrypted settings, deployment IDs, service files, approvals and keys. Prove restoration in isolation. Preserve the old provider database separately with its own disposal authorization. Never convert passwords, MFA factors, session cookies or refresh records.
3. Prepare the new files from approved examples or use the [dry-run converter](IDENTITY_TRUST.md). Review each proposed change without circulating secret files. Both server entry points require a version-one identity profile. Keep the Management encryption key unchanged on upgrade. Provision new keys using a cryptographically secure generator only on a new site. Provision the external account and factors separately.
4. Review the [principal inventory](../management/tools/principal-migrate/README.md). Require one approved local owner for each retained account and an exact external subject for every active human user. Resolve collisions, deleted entries, role changes and ambiguous group labels before applying anything. Run the offline principal tool once. Compare before and after counts, domain and account ownership, groups, routes, policies, peer key associations and database revisions with the signed snapshot. A new site uses the explicit `newSite` form. Reject implicit account linking.
5. For an already initialized HA deployment, run the fingerprint transition below. An unbound fresh database initializes the deployment row and Redis marker on the first approved startup. Install the [generation-two authority](ISSUER_STATE.md), both live readers and a deployment file before starting Management. Keep the second node offline until that initialization succeeds. Never manufacture a missing marker. Sites moving between different database endpoints or rotating the datastore key need a separate reviewed change window.
6. Test each node with public ingress still closed. Check a bound owner and ordinary user, unknown subject, wrong audience, changed group, rollback of signing-key epoch, restart, exact peer replay, changed intent, logout and map withdrawal. Test both directions of Signal delivery, endpoint route/DNS behavior and an actual encrypted peer path. Require no outstanding receipt ambiguity or unreviewed differences. Hold traffic if independent site qualification is missing.
7. Enable only the qualified ingress and clients. Monitor publication age, rejected admissions, lease expirations, PostgreSQL or Redis errors and stale network revisions. Revoke access locally on withdrawal. Do not promise immediate external logout to disconnected systems.

## Upgrade an initialized fingerprint

Run `identity-cutover` as the trusted service account on each node using the local protected profile while every writer is stopped. Add `-standalone` for Management JSON. Plan reads the existing deployment, principal approval and Redis marker. Both operators independently compare and sign the same digest. For a single host use a second controlled review of that same plan. Different digests block the change.

```sh
identity-cutover -config /etc/netbird-ha/server.yaml -action plan
identity-cutover -config /etc/netbird-ha/server.yaml -action apply \
  -trust /etc/netbird-ha/reviewers.json -review /var/lib/netbird-ha/migration/cutover-review.json \
  -approval APPROVED_PLAN_DIGEST -peer-approval INDEPENDENTLY_VERIFIED_DIGEST
```

A root-only source YAML may be read from the installed private copy at `/opt/netbird-ha/service-config/netbird.conf` by the service account. The reviewed digest binds the exact old and new fingerprints, cluster ID, deployment ID, enrollment receipt and Redis endpoint. Under the shared advisory lock, apply checks the marker, records a one-time receipt and changes only the fingerprint. The deployment ID, Redis marker and transport key derivation stay intact. Repeat the identical request on an ambiguous response. Never delete the transition row to allow another change. The second approval argument checks digest equality. Independent signature and operator verification are operational controls.

## Rollback and refusal

If a precondition fails, leave admissions blocked. Before any new writes, restore only the complete matching software, service files, database snapshots, Redis authority and key set on isolated hosts. After admission, preserve a separate copy of all new receipts, policy changes and withdrawals. Reconcile them under owner review and reapply suspensions before reconnecting any previous system. Never point older executables at upgraded state. Installer `recover` handles local activation bookkeeping only. It does not reverse database changes. Require an independently approved rollback record, fresh sign-ins and the same placement and withdrawal tests before reentry.
