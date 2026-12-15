<!-- README.md|management/tools/issuer-sync/README.md|rev 2.0.0 -->
# Private issuer reader

Use one reader identity, client certificate and configuration for each of CLI, dashboard and every resource audience. The command opens an outbound TLS 1.3 connection to the independently enrolled private service and a separate connection to the **Management PostgreSQL writer**. It never opens an HTTP listener or connects to the issuer database. Do not reuse a public JWT trust file, a resource decision certificate or a credential decision signing key. The configured endpoint and source address are literal IPs. The Host value supplies the independent TLS DNS name and includes the same numeric port.

## Before activation

1. Fence all writers, retain a verified offline backup and pin the independently reviewed deployment, keyset and stream floors outside that backup. Complete the authority upgrade on a single primary. Keep Management traffic blocked until every required reader has imported and acknowledged its current head. The public trust profile and the upgrade must agree on issuer, organization, deployment and stream UUIDs. The writer must have a trusted key epoch and keyset digest before admission.
2. Review [access.sql](access.sql) with the database owner. Apply it once in the target Management database after upgrade using psql with `-X -v ON_ERROR_STOP=1`. It creates three non-login roles in a dedicated cluster. It revokes public schema creation. Confirm this change against existing applications first. Use separate login identities, grant only CONNECT to this database and lock down each login's search path to `pg_catalog, public`. Prevent untrusted object creation or temporary table shadowing. Disallow role creation, superuser, database ownership, replication, bypass of row policies and arbitrary role switching. Set statement, lock and idle transaction timeouts. Require durable primary commits and an authoritative clock.
3. Temporarily grant `nbha_stream_init` to the reader login for supervised initialization. Revoke it immediately afterward, then grant `nbha_stream_reader` to that login. Grant `nbha_stream_check` to the Management application in addition to its existing rights. This permits share locks without write access to meaningful cursor fields. The workload enrollment role separately needs SELECT and INSERT on `issuer_peer_bindings`. The reader is trusted to project events across the one deployment in this database. Its database permissions alone do not isolate different audiences. Protect its credentials accordingly.
4. Prepare the offline source file as root with mode 0600 under `/etc/netbird-ha/`. Give each service its own root-owned directory such as `/etc/netbird-ha/issuer-cli`, group `nbha-issuer-cli`, mode 0750. Install the per-service private key, database file and runtime configuration as the service UID with mode 0600. Install CA, CRL, client certificate and independent floor as root with reader-specific group and mode 0640. The reader must have directory traversal permission. No symlinks, path aliases or group/world-writable ancestors are accepted. Use absolute paths, no exported connection options and no shell interpolation. In particular, unset all PG-prefixed process variables.
5. Review that every mandatory source is current and immutable. The installer prepares the service configuration as `/opt/netbird-ha/service-config/issuer-cli.conf` for the CLI instance. Use the corresponding dashboard and resource instance paths and users. Commit no populated configurations, signatures, approval materials, passwords, client keys or live evidence.

## Configuration

This example describes the shape only. Replace every example identity, IP, endpoint, hash, label and expiry with approved values. These example pins intentionally do not verify.

```json
{
  "scope": {
    "protocol": 1,
    "stream_id": "11111111-1111-4111-8111-111111111111",
    "deployment_id": "22222222-2222-4222-8222-222222222222",
    "org_id": "33333333-3333-4333-8333-333333333333",
    "issuer": "https://login.example.net",
    "audience": "netbird-cli",
    "epoch": 1
  },
  "transport": {
    "address": "192.0.2.10:8443",
    "sourceIP": "192.0.2.11",
    "host": "feed.internal.example.net:8443",
    "caFile": "/etc/netbird-ha/issuer-cli/ca.pem",
    "crlFile": "/etc/netbird-ha/issuer-cli/issuer.crl",
    "certFile": "/etc/netbird-ha/issuer-cli/client.pem",
    "keyFile": "/etc/netbird-ha/issuer-cli/client.key",
    "clientSHA256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "serverSHA256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "signingKey": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "signingSHA256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    "crlFloor": 3
  },
  "uncertaintyMS": 1000,
  "dsnFile": "/etc/netbird-ha/issuer-cli/writer",
  "floorFile": "/etc/netbird-ha/issuer-cli/floor.json",
  "mappings": []
}
```

Leaf pins use SHA-256 of DER bytes. The independent response key is lowercase hex of the 32-byte Ed25519 public key. Its identifier hashes those 32 bytes. Use the current revocation list signed by the enrolled issuing CA and a separately recorded monotonically increasing CRL number floor. Uncertainty is the measured upper bound for local clock error in milliseconds, in the range 1 through 2000. Stop admission on loss of synchronization. Never decrease a safety margin to obtain a positive test.

Each approved directory group requires one mapping entry with fields `account`, `group`, `version`, `connector_id`, `resource_id` and `label_sha256`. The first two are exact reviewed local IDs. The version is a positive integer. The connector and immutable resource IDs are canonical UUIDs. Hash the exact UTF-8 label bytes. Install the matching local group and review its account and provenance before initialization. An empty mapping list can only admit identities with complete empty managed membership.

The protected database file contains one fully specified URL of the form `postgresql://LOGIN:ENCODED_PASSWORD@writer.example.net:5432/management?sslmode=verify-full&sslrootcert=/etc/netbird-ha/issuer-cli/pg-ca.pem`. Percent-encode URL credentials. Use a single host, a database-specific CA and SCRAM. Never pass this URL on the command line. A colocated installation can instead use a peer-authenticated dedicated Unix socket. Configure PostgreSQL to create it under a root- or postgres-owned path below /run with no group or world write permission on any ancestor. The operating system and database usernames must match. Restrict local HBA entries to the named database and reader using peer authentication.

```json
{"socket":"/run/nbha-postgres","port":5432,"database":"management","user":"nbha-issuer-cli"}
```

The external floor file is a JSON object containing the identical `scope` object plus all of these required fields.

| Field | Source |
| --- | --- |
| deploymentSHA256 | Independently approved deployment configuration digest |
| minimumCursor, minimumDigest | Last independently witnessed stream cursor and its exact event digest |
| minimumIssuedMS | Earliest acceptable signed checkpoint time in Unix milliseconds |
| minimumKeyEpoch, minimumKeyset | Positive external public key epoch floor and its accepted keyset digest |
| validUntilMS | Short owner-approved floor expiry in Unix milliseconds |

Use cursor zero and exactly 64 ASCII zeros only for a newly commissioned, reviewed empty history. Never reset a restored installation to genesis. Keep both a durable independent witness and the latest read-only local copy. Advance the floor before restoring a writer or moving a reader. Renew before expiry. A missing file, a wrong digest at the same epoch, or history below any floor closes admission.

## Ordered commissioning and recovery

As the instance account, run the installed executable with `--config /opt/netbird-ha/service-config/issuer-cli.conf` and one action at a time.

| Action | Expected result |
| --- | --- |
| `--action probe` | Read-only signature, endpoint and continuity rehearsal for up to 1,024 events. Does not acknowledge or grant access. |
| `--action init` | Under the temporary initialization role install the configuration binding, reader identity and approved group mappings. Repeat only for identical configuration. |
| `--action once` | Under the runtime role import signed pages, recover pending acknowledgments, verify disclosed entitlements and open a bounded policy window. |
| `--action run` | Hold the database session lock and poll approximately every two seconds. Supervise this process with the installed unit. |
| `--action snapshot` | With the service stopped and admissions fenced, prove continuity from genesis through the signed manifest, install the verified suffix, catch up and acknowledge it. |

Inspect the writer before resuming traffic. A nonempty eligible scope must have matching cursor, acknowledged cursor and head cursor, equal local and head digests, an unexpired deadline, and both blocked and fault false. Confirm the configured deployment is active. Watch the live views and pending receipts continuously. An acknowledgment confirms the committed import only. Verify publication, endpoint enforcement and session termination separately.

```sql
SELECT audience, cursor, acknowledged, head_cursor, blocked, fault,
       deadline, last_apply, last_ack, 131072 - head_cursor AS remaining_snapshot_events
FROM issuer_scope ORDER BY audience;
SELECT stream_id, count(*) AS pending
FROM issuer_outbox WHERE recorded_ms IS NULL GROUP BY stream_id;
```

The command resumes an interrupted snapshot by its recorded UUID and revalidates each page. Evidence retention consumes database space, including exact signed responses and snapshot pages. Budget for at least 4,096 pages, transactional replay, indexes, WAL, backups and normal polling evidence. Measure growth and plan a separate reviewed stream rollover well before the 131,072-event ceiling. An incomplete snapshot keeps admissions closed. A failed replay, missing history or a changed owner binding requires operator investigation. Do not delete a lockout, rewind a cursor, remove evidence, change enrolled pins in place or weaken the clock threshold. Trust rotation and changed mappings need a separately reviewed fenced enrollment transition. Preserve terminal withdrawals and require fresh identity proof when continuity cannot be established.

## Rehearse on a disposable Debian guest

Use a clean Trixie QEMU guest and PostgreSQL 17.12-0+deb13u1. Compile the test executables from the source root using `go test -c -p 1 -o issuer-state.test ./management/server/issuerstate` and `go test -c -p 1 -o issuer-transport.test ./management/server/issuerstate/transport`. Copy them to a guest directory that the non-root test user can traverse. Supply the independent issuer's synthetic signed transcript to the guest separately. Never expose production credentials to this fixture.

Run the following only inside the isolated guest with no other database of this name. The integration test assumes a PostgreSQL operating system account, peer authentication, /var/run/postgresql and a writable /var/lib/postgresql owned by that account.

```sh
set -eu
sudo -u postgres createdb issuer_reader_fixture
trap 'sudo -u postgres dropdb issuer_reader_fixture' EXIT
sudo -u postgres /opt/issuer-transport.test -test.v
sudo -u postgres /opt/issuer-state.test -test.v -issuer-guest-fixture -issuer-conformance /opt/issuer-conformance.json
```

The signed transcript check requires a real independent conformance vector. The transaction test uses synthetic events and a limited authority schema. Exercise the installed reader separately against a real TLS publisher, a distinct Management writer and the least-privilege database roles. Check receipt replay, a currently active generation and a revoked one, signed snapshot restoration, an application-specific withdrawal and disabled stream refusal. Do not infer production traffic cutoff from transaction or transcript tests alone.
