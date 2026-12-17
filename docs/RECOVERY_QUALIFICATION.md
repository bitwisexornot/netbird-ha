<!-- RECOVERY_QUALIFICATION.md|docs/RECOVERY_QUALIFICATION.md|rev 4.2.0 -->
# Signed recovery and isolated change qualification

Use these tests only in disposable full-system Debian Trixie guests on an isolated network. The sender fixture is a generated, signed journal. It exercises the network transport and receiving PostgreSQL transaction path together. An independent production issuer, custody witnesses and a physical site remain separate acceptance conditions.

## Signed snapshot path

Build the test binary on the compilation host.

```sh
go test -c -o issuer-recovery.test ./management/server/issuerstate
```

Install the binary on two guests with a private routed path between them and no external route. The receiver needs PostgreSQL 17.12 or a subsequently qualified package, an empty database named `issuer_reader_fixture` and its local PostgreSQL operating-system account. Generate disposable TLS and signing material in the sender. Use the actual isolated IPv4 or IPv6 addresses in place of the examples.

```sh
./issuer-recovery.test -test.v -test.run '^TestRecoveryNetwork$' \
    -issuer-network-role=prepare \
    -issuer-network-dir=/root/recovery-fixture \
    -issuer-network-client-dir=/var/lib/postgresql/recovery-fixture \
    -issuer-network-bind=192.168.50.5:19443 \
    -issuer-network-source=192.168.50.6
```

Transfer only the contents of `/root/recovery-fixture/client/` to the receiver's matching absolute path. Verify the copy and its public certificate pin. Assign the files to the receiver's local postgres user and use mode 0700 for the directory and 0600 for the files. The sender's signing seed must remain on the sender in its protected server directory. Do not import fixture credentials into a deployed service or share them with the receiving test process.

On the sender, run the test in its explicit listening mode and wait for readiness.

```sh
./issuer-recovery.test -test.v -test.run '^TestRecoveryNetwork$' \
    -test.timeout=2h -issuer-network-role=sender \
    -issuer-network-dir=/root/recovery-fixture/server
```

On the receiver, run the compiled copy as postgres.

```sh
runuser -u postgres -- /usr/local/libexec/issuer-recovery.test \
    -test.v -test.run '^TestRecoveryNetwork$' -test.timeout=2h \
    -issuer-network-role=reader \
    -issuer-network-dir=/var/lib/postgresql/recovery-fixture
```

Check the 35-event admitted prefix, 32 unresolved subjects and one mapped subject. The sender deliberately interrupts the second snapshot page after writing only part of its declared body. The receiver must remain blocked and must reuse the exact original operation ID. The sender then serves the entire immutable 4,096-page snapshot. On final acknowledgment the sender persists the receipt and interrupts the reply. The receiver must retain 131,072 events with a pending acknowledgment and remain blocked until it authenticates the original receipt. The receiver then maps the 32 delayed subjects and verifies the whole stored signed envelope inventory.

A selective database restore may preserve the event journal while removing its materialized effects. During snapshot replay the reader now requires the contiguous retained cursor prefix, the matching generation including terminal state, current subject projection, explicit fences and generation-bound withdrawal proof. A superseding subject revision is allowed. A missing or conflicting effect keeps the scope blocked. The test removes a fence, changes a terminal generation, removes a subject row and changes an entitlement digest in separate rolled-back transactions to check refusal. At reader startup, while the admission gate is blocked and the stream lock is held, the reader also verifies the retained cursor/event/outbox relationship, terminal states, fences, observations and subject projections before accepting an active scope. A partial snapshot application may have advanced its materialized event prefix while leaving the accepted cursor unchanged. This is valid only with the durable active snapshot; missing snapshot state, a discontinuous event journal, missing outbox receipt or missing projection requires operator reconciliation. It does not replace the independent recovery witness, or establish defense against a privileged owner with indefinite database modification access.

The startup regression uses a separate empty guest database; it verifies partial materialization and rollback-loss refusal without interfering with the live recovery trial.

```sh
runuser -u postgres -- createdb issuer_startup_fixture
runuser -u postgres -- /usr/local/libexec/issuer-recovery.test \
    -test.v -test.run '^TestIssuerWriter$' -issuer-guest-fixture \
    -issuer-writer-database=issuer_startup_fixture
runuser -u postgres -- dropdb issuer_startup_fixture
```

Terminate the test sender after the receiver reports its final result. Remove the test-only keys, files and database. Keep the result summary and public artifact digests only. Do not copy private proofs, credentials or fixture database files into a release.

## Isolated review label

The change trial is limited to one non-networked label in a separate PostgreSQL schema. Build on the host and install the test executable and `management/tools/mcp-bridge/label.sql` in a disposable guest.

```sh
go test -c -o mcp-label.test ./management/server/mcptrust
```

Run the test as root on the guest only after confirming that PostgreSQL is running and the test database, roles and service directories are absent. It creates and removes these isolated fixtures itself. The schema file must be readable by the postgres account.

```sh
./mcp-label.test -test.v -test.run '^TestLabelExecutorGuest$' \
    -mcp-label-guest-sql=/var/lib/postgresql/label-qualification42.sql
```

The two local executors use distinct unprivileged operating-system and database logins and separate ledgers. They compete for the same target revision using distinct signed proposals. Exactly one effect and receipt may commit. The second enrolled local executor then retrieves the original historical receipt without applying a new effect. A withdrawn new claim is refused. An independently issued inverse advances the revision once. A decision that expires while the target row is locked must roll back. Direct table writes from both executor roles must fail.

The test's isolated signing duties do not constitute independent human review. Live network policy changes and arbitrary management mutations remain outside this private example.
