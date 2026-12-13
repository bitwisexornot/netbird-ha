<!-- docs/ha-parity/fork-path-disposition.md | rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# Fork path dispositions

The legacy fork snapshot is `f1cf7f6b9d91ffd17aeb83f81ee61c351cd88442`. This list covers every path changed from common base `d6f08e48408a7a09995076c4bd595832555eb407` through that snapshot. The donor is the annotated tag `v0.85.1`, peeled to `27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31`. The cross-fork comparison returned 56 paths, with one fork commit ahead and 874 upstream commits beyond the common base. It is distinct from the 3,130-path tree comparison. [GitHub comparison](https://github.com/netbirdio/netbird/compare/v0.85.1...bitwisexornot:main)

Each row gives the intended implementation destination. The stage number identifies when to apply or qualify that disposition. Original paths remain inspectable at the immutable legacy snapshot. Verify actual changes through the stage diffs and guest evidence. Track runtime contracts independently in [feature-contracts.md](feature-contracts.md).

| Legacy path | Fork delta | Disposition and stage |
| --- | --- | --- |
| `.env.example` | Added | Retire the active environment template with the Compose runner in 01. Provide file-backed service examples and a deliberate legacy import in 03–06. |
| `.gitignore` | Modified | Reconcile donor patterns with fork-generated native artifacts and evidence paths in 02. Keep inputs and runtime secrets outside tracked files. |
| `CHANGELOG.md` | Added | Retain attributable fork history from the pinned snapshot. Reconcile documentation with donor in 02 and document operator-visible changes in 08. |
| `README.md` | Modified | Point operators at the native lab in 01. Reconcile the donor feature overview and fork setup instructions in 02 and 08. |
| `README_FORK.md` | Added | Retain a concise fork overview, with HA claims linked to measured guest evidence in 08. Supersede historical Compose and rebase directions in 01. |
| `combined/cmd/config.go` | Modified | Use donor's supported `server` configuration and typed projection in 02. Expose validated file-backed HA settings in 04–05, including actual secret references. Validate edge trust inputs in 06. |
| `combined/cmd/root.go` | Modified | Use donor startup, authentication, admin and routing contracts in 02. Wire and close Signal and Management HA resources in 04–05. Review diagnostics and error redaction in 06. |
| `docker-compose.ha-test.yml` | Added | Retire the executable Compose topology in 01. Recreate independently faultable native services and routes through 01 and 06. |
| `docs/BUILD_DEPLOY.md` | Added | Replace executable Compose directions with the QEMU lab and staged-input requirements in 01. Finish native deployment instructions in 06 and 08. |
| `docs/REBASE_GUIDE.md` | Added | Replace stale refs and force-push directions with verified provenance, linear phases and reviewable path dispositions in 01. |
| `docs/TESTING.md` | Added | Replace Docker test directions and historic pass claims with the native evidence and scenario mapping in 01. Close behavioral coverage in 08. |
| `go.mod` | Modified | Import the donor module and Go toolchain baseline in 02. Qualify exact grpc-go and go-redis revisions and the resolved module graph in 03. |
| `go.sum` | Modified | Import donor checksums in 02. Regenerate narrowly for 03 dependency pins and verify with the locked offline input cache. |
| `management/Dockerfile` | Modified | Retire the image build in 01. Cover its binary, runtime prerequisites, service identity and entry point in 02–03. |
| `management/cmd/management.go` | Modified | Preserve donor standalone CLI and startup semantics in 02. Project full typed HA configuration, apply precedence and validate clean shutdown in 05. |
| `management/internals/controllers/network_map/controller/controller.go` | Modified | Retain donor network-map DB, ownership and affected-peer reasons in 02. Attach cross-node invalidation at durable mutation boundaries and recalculate authorized maps in 05. |
| `management/internals/controllers/network_map/update_channel/updatechannel.go` | Modified | Retain donor session-owned local streams in 02. Subscribe with bounded lifecycle controls and reconcile missed management notifications in 05. |
| `management/internals/modules/peers/ephemeral/manager/ephemeral.go` | Modified | Keep donor cancellation regression and durable liveness behavior in 02. Reconcile expiry, concurrent reconnects and failed cleanup in 05. |
| `management/internals/server/boot.go` | Modified | Retain donor routing and store boundaries in 02. Inject actual cache, lock and replication dependencies through the production construction path in 05. |
| `management/internals/server/config/config.go` | Modified | Import donor schema in 02. Attach validated typed management HA settings and explicit secret references in 05. |
| `management/internals/server/controllers.go` | Modified | Preserve donor controller factories in 02. Wire ephemeral cleanup, network-map replication and dependency lifecycle in 05. |
| `management/internals/server/server.go` | Modified | Preserve donor startup, readiness and resource-release hooks in 02. Register HA resources early enough for serving, with bounded cleanup on all exit paths, in 05. |
| `management/internals/shared/grpc/loginfilter.go` | Modified | Preserve donor public behavior in 02. Make shared state serializable, distinguish misses from failures, and exercise cross-node admission in 05. |
| `management/internals/shared/grpc/loginfilter_test.go` | Modified | Retain donor and legacy behavioral assertions in 02 and add shared Redis regression cases in 05. Run them in guests. |
| `management/internals/shared/grpc/server.go` | Modified | Keep donor wire, auth, liveness and stream behavior in 02. Enforce required exclusion and session ownership and use shared production wiring in 05. |
| `management/internals/shared/grpc/token_mgr.go` | Modified | Retain donor TURN, Relay and PeerAuth refresh in 02. Validate effective lifetimes, reconnect and teardown across replicas in 05–06. |
| `management/internals/shared/grpc/token_mgr_test.go` | Modified | Keep donor credential and refresh assertions in 02. Exercise expiry, refresh and transport use through qualified fixtures in 05–06. |
| `management/server/distributed/config.go` | Added | Replace inconsistent legacy environment parsing with one validated configuration projection. Retain deliberate import of relevant legacy settings in 05. |
| `management/server/distributed/lock.go` | Added | Replace the old lease implementation with cancellable owner-checked renewal and release in 04. Enforce durable fencing or transactional invariants at callers in 05. |
| `management/server/distributed/registry.go` | Added | Use donor database-backed Management liveness as authority. Implement a bounded Redis representation only if a demonstrated routing consumer needs it in 05. |
| `management/server/management_proto_test.go` | Modified | Reconcile legacy test construction with donor protobuf and auth behavior in 02. Verify real two-node RPC state changes in 05. |
| `management/server/management_test.go` | Modified | Preserve donor management assertions with native fixtures in 02. Add HA lifecycle coverage at the owning service boundaries in 05 and 08. |
| `management/server/types/proxy_access_token.go` | Modified | Retain donor canonical generation and full SHA-256 storage lookup. Qualify receipt of legacy checksums or exercise controlled rotation, including expiry and scope, in 05 and 07. |
| `original_readme.md` | Added | Retain historical source attribution from the pinned snapshot. Make the current upstream and fork documentation discoverable in 02. |
| `postgres-init.sh` | Added | Retire its container entry-point role in 01. Stage idempotent, least-privilege provisioning for scoped data stores in 03. |
| `shared/distributed/config.go` | Added | Introduce a validated file-backed shared configuration, stable instance identities and collision-free namespace rules in 04. |
| `shared/distributed/redis.go` | Added | Use the qualified go-redis version with actual trust settings, cancellable connection checks and cleanup in 04. |
| `signal/cmd/root.go` | Modified | Retain donor entry points and handle legacy listener or address separation in 02–04. Feed typed HA settings and normal stop signals into the service in 04. |
| `signal/cmd/run.go` | Modified | Keep donor PeerAuth and serving behavior in 02. Compose Signal HA options and close all owned resources on failure and shutdown in 04. |
| `signal/metrics/app.go` | Modified | Preserve donor labels and compatibility in 02. Integrate bounded HA readiness, routing and failure metrics in 04. |
| `signal/server/config.go` | Added | Keep explicit HA selection, validate lease and retry timing, and require trust and signing material for the internal deployment contract in 04. |
| `signal/server/signal.go` | Modified | Retain donor peer-key validation, authentication, stream serialization and health handling in 02. Add session-owned Redis leases and authenticated cross-instance delivery in 04. |
| `tests/integration/Dockerfile.agent` | Added | Retire the image recipe in 01. Stage native WireGuard client binaries and use isolated peer guests. |
| `tests/integration/Dockerfile.test` | Added | Retire the containerized test runner in 01. Execute precompiled test bodies inside guests. |
| `tests/integration/README.md` | Added | Replace with the scenario index, required fixture contracts, and result rules in 01. |
| `tests/integration/config/management-2.json` | Added | Retire the legacy fixture in 01. Generate node-specific file-backed config and stable test identities in the guest, with local secrets excluded from evidence. |
| `tests/integration/config/management.json` | Added | Retire the legacy fixture in 01. Use the native baseline fixture with a guest-reachable issuer and scoped PostgreSQL stores. |
| `tests/integration/go.mod` | Added | Retire the separate legacy module when its scenarios are captured in 01. Use the pinned root module and guest-native harness for new regressions. |
| `tests/integration/go.sum` | Added | Retire with the separate integration module in 01. Verify replacement module inputs against the applicable root lock in 02–03. |
| `tests/integration/helper_test.go` | Added | Replace Docker control and direct state-seeding helpers in 01. Use guest service control, supported seeding APIs, bounded waits and redacted logs. |
| `tests/integration/management_ha_test.go` | Added | Preserve all seven case intents in 01. Qualify live network-map propagation, authorization, true failover and service-owned persistence in 05 and 08. |
| `tests/integration/scripts/agent-setup.sh` | Added | Retire the container bootstrap in 01. Use native service commands and protected, test-scoped enrollment material. |
| `tests/integration/scripts/build.sh` | Added | Retire the Compose build in 01. Prepare deterministic host builds at the required toolchain and job limits for allocation to guests. |
| `tests/integration/scripts/init-test-data.sh` | Added | Replace credential-bearing direct state setup in 01. Boot disposable state and use supported administrative/API setup with redacted evidence. |
| `tests/integration/scripts/run-tests.sh` | Added | Replace container execution, broad waits and unchecked failures in 01. Record exact guest commands, fixture readiness and per-case outcomes. |
| `tests/integration/signal_ha_test.go` | Added | Preserve all seven case intents in 01. Convert synthetic peer identities to valid supported keys and qualify actual cross-node Signal activity in 04 and 08. |

The separate `combined/cmd/token.go` file exists in the pin but is outside the authoritative 56-path delta. Review affected adjacent files even when they belong to the common base. The donor's `combined/cmd/admin.go` provides the corresponding admin token command and legacy alias.
