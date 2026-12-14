<!-- ALTERATIONS.md|ALTERATIONS.md|rev 1.1.0 -->

# NetBird HA alterations

This inventory records every tracked path changed in this NetBird HA revision relative to the upstream NetBird `v0.85.1` Git tree. It includes product code, regression tests, build and deployment inputs, licensing and supporting documentation. For inherited fork paths, see the [56-path reconciliation](docs/ha-parity/fork-path-disposition.md). For design, upgrade and review evidence, see the [Stage 07 review](docs/ha-parity/stage07-review.md) and [defect ledger](docs/ha-parity/defect-ledger.md). See the [Stage 08 dependency and notice inventory](docs/ha-parity/stage08-dependencies.md) for the audited Linux build dependencies and third-party notices.

## Comparison basis

| Input | Verified identity |
| --- | --- |
| Donor revision | Annotated `v0.85.1` tag `cb2780ab4d6ccacabc82bf37a5dac83bc5168cd2`, commit `27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31` |
| Donor Git tree | `881592761860d8b9dbfbd3fbdb453a104b720ec4` |

The donor tree contains 3,797 tracked files. The comparison uses each Git path, blob and file mode. [Original donor tree](https://github.com/netbirdio/netbird/tree/v0.85.1)

`A` identifies an added path, `M` a modified path, `D` a deleted path, and `T` a file-type change. Modification includes file mode. Moves appear as deletion and addition at the archived and current paths.

| Scope | Added | Modified | Deleted | Type change | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| GitHub automation and contribution policy | 3 | 10 | 31 | 0 | 44 |
| Native build, release packaging and client tooling | 1 | 16 | 33 | 0 | 50 |
| Go dependency locks | 0 | 2 | 0 | 0 | 2 |
| Combined service entry point | 1 | 5 | 0 | 0 | 6 |
| Management startup, configuration and admin CLI | 10 | 13 | 0 | 0 | 23 |
| Management persistence, liveness and map propagation | 5 | 29 | 1 | 0 | 35 |
| Management RPC, Proxy authorization and credential issuance | 4 | 14 | 0 | 0 | 18 |
| Embedded identity, instance setup and Management HTTP | 3 | 11 | 0 | 0 | 14 |
| Management caches, audit and delegated grants | 3 | 11 | 0 | 0 | 14 |
| Signal ownership and distributed primitives | 16 | 7 | 0 | 0 | 23 |
| Relay listeners, readiness and forwarding trust | 3 | 6 | 0 | 0 | 9 |
| Native installer, edge, Dashboard and systemd | 23 | 1 | 14 | 0 | 38 |
| Donor test harness and native service fixtures | 4 | 54 | 0 | 0 | 58 |
| QEMU runner, topologies and compatibility regressions | 95 | 0 | 0 | 0 | 95 |
| Parity, review and operations documentation | 35 | 1 | 0 | 0 | 36 |
| **Total** | 206 | 180 | 79 | 0 | 465 |

To reproduce the exact path/status comparison, run this from the repository root at this revision. In a fresh clone, fetch `refs/tags/v0.85.1` from `netbirdio/netbird` and verify that it resolves to the donor commit above.

```bash
git diff --name-status --no-renames 27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31 HEAD
```

Use the comparison above when a subsequent change adds, deletes, moves or restores files, then update this inventory for that revision.

## Stage 07 review entry points

| Source boundary | Stage 07 change |
| --- | --- |
| `management/server/peer.go` and `management/server/store/sql_store_peer_connection.go` | Commit embedded-proxy liveness and the affected account network-map revision together in PostgreSQL. The store covers fenced connect, disconnect, lease sweep and instance release. |
| `idp/dex/connector.go`, `idp/dex/provider.go`, `idp/dex/setup.go` and the Management provider wiring | Use configured owner and connector values to seed shared identity state. Keep committed credentials and connector settings authoritative during replica startup. The Combined example documents the bootstrap password hash. The guest Dex suite covers the PostgreSQL behavior. |
| `infrastructure_files/native/activation.py` and `tests/integration/guest/stage03_lifecycle.py` | Distinguish a committed release switch from a pending rollback after interruption. Attempt every service stop and retain recovery state when one fails. Guest regressions exercise stop refusal and interruption after the switch commits. |
| `tests/integration/guest/stage07_proxy_token.py` and `tests/integration/guest/stage07proxy/main.go` | Issue a disposable legacy proxy credential through the operator CLI and validate its actual mapping stream using private guest state. |
| [Stage 07 QEMU upgrade](tests/integration/guest/STAGE07.md) and [legacy cutover and recovery](docs/ha-parity/stage07-upgrade.md) | Translate legacy settings, separate incompatible Redis generations, and exercise the maintenance cutover and restoration of matching databases and original binaries. |
| `tests/integration/qemu/run.py` and `tests/integration/guest/stage07_upgrade.py` | Redact legacy proxy credentials from guest evidence and check the filter with a synthetic value. Emit recovery and checkpoint loss timings separately from credential evidence. |

## Stage 08 qualification and handoff entry points

| Source boundary | Stage 08 change |
| --- | --- |
| `tests/integration/guest/stage08_ha.py` and `tests/integration/qemu/run.py` | Add the two-guest native soak, including bounded service faults and recovery checks for Management, Signal, PostgreSQL, Redis and Traefik. Register the soak’s private, restricted peer-link fixture. |
| `tests/integration/qemu/stage08-focused.example.json`, `tests/integration/qemu/stage08-compatibility.example.json` and `tests/integration/qemu/stage08-donor-e2e.example.json` | Define the focused, legacy compatibility and donor end-to-end guest actions. See the [coverage crosswalk](docs/ha-parity/stage08-coverage.md) and [evidence index](docs/ha-parity/stage08-evidence.md) for the recorded results. |
| `README.md`, `docs/BUILD_DEPLOY.md`, `docs/TESTING.md` and `infrastructure_files/native/INSTALLER.md` | Document the native build and activation workflow, operating constraints and test boundary. |
| [Stage 08 dependency and notice inventory](docs/ha-parity/stage08-dependencies.md) | Record the exact built Linux binaries, linked Go module versions and root notice hashes, and native services and Dashboard inputs. |

## GitHub automation and contribution policy

Fork workflows retain title, lint and license checks and opt-in build validation. The upstream release, publication, mirror and container-based test automation was removed along with contribution surfaces specific to the upstream project.

| Status | Repository path |
| --- | --- |
| `D` | `.github/DISCUSSION_TEMPLATE/ideas-feature-requests.yml` |
| `D` | `.github/DISCUSSION_TEMPLATE/issue-triage.yml` |
| `D` | `.github/DISCUSSION_TEMPLATE/q-a-support.yml` |
| `A` | `.github/ISSUE_TEMPLATE/bug-issue-report.md` |
| `M` | `.github/ISSUE_TEMPLATE/config.yml` |
| `A` | `.github/ISSUE_TEMPLATE/feature_request.md` |
| `D` | `.github/ISSUE_TEMPLATE/validated_issue.yml` |
| `A` | `.github/WORKFLOWS.md` |
| `D` | `.github/dependabot.yml` |
| `M` | `.github/pull_request_template.md` |
| `D` | `.github/scripts/test-homebrew-cask.sh` |
| `D` | `.github/workflows/agent-network-e2e.yml` |
| `D` | `.github/workflows/buf.yml` |
| `M` | `.github/workflows/check-license-dependencies.yml` |
| `D` | `.github/workflows/discord-release.yml` |
| `D` | `.github/workflows/docs-ack.yml` |
| `D` | `.github/workflows/forum.yml` |
| `D` | `.github/workflows/frontend-ui.yml` |
| `D` | `.github/workflows/git-town.yml` |
| `D` | `.github/workflows/golang-test-darwin.yml` |
| `D` | `.github/workflows/golang-test-freebsd.yml` |
| `D` | `.github/workflows/golang-test-linux.yml` |
| `D` | `.github/workflows/golang-test-windows.yml` |
| `M` | `.github/workflows/golangci-lint.yml` |
| `D` | `.github/workflows/install-script-test.yml` |
| `D` | `.github/workflows/mcp-catalog.yml` |
| `D` | `.github/workflows/mcp-e2e.yml` |
| `M` | `.github/workflows/mobile-build-validation.yml` |
| `D` | `.github/workflows/no-new-replace.yml` |
| `M` | `.github/workflows/pr-title-check.yml` |
| `M` | `.github/workflows/proto-version-check.yml` |
| `D` | `.github/workflows/redhat-certify.yml` |
| `D` | `.github/workflows/release-scripts-test.yml` |
| `D` | `.github/workflows/release.yml` |
| `D` | `.github/workflows/reverse-proxy-e2e.yml` |
| `D` | `.github/workflows/sync-main.yml` |
| `D` | `.github/workflows/sync-tag.yml` |
| `D` | `.github/workflows/test-homebrew-cask.yml` |
| `D` | `.github/workflows/test-infrastructure-files.yml` |
| `D` | `.github/workflows/ui-translations.yml` |
| `D` | `.github/workflows/update-docs.yml` |
| `M` | `.github/workflows/wasm-build-validation.yml` |
| `M` | `AGENTS.md` |
| `M` | `CONTRIBUTING.md` |

## Native build, release packaging and client tooling

The Makefile, release configurations and desktop tasks use native build tools. Legacy container images, entry points and container-only development and test paths were removed. Client metrics and link changes document native fixture and operation paths.

| Status | Repository path |
| --- | --- |
| `D` | `.devcontainer/Dockerfile` |
| `D` | `.devcontainer/devcontainer.json` |
| `D` | `.dockerignore` |
| `D` | `.dockerignore-client` |
| `M` | `.goreleaser.yaml` |
| `M` | `.goreleaser_ui.yaml` |
| `M` | `.goreleaser_ui_darwin.yaml` |
| `M` | `.goreleaser_ui_gtk3.yaml` |
| `M` | `.goreleaser_ui_linux_arm64.yaml` |
| `M` | `Makefile` |
| `M` | `README.md` |
| `D` | `client/Dockerfile` |
| `D` | `client/Dockerfile-nblink` |
| `D` | `client/Dockerfile-rootless` |
| `D` | `client/Dockerfile-rootless.ubi` |
| `D` | `client/internal/metrics/infra/.env.example` |
| `M` | `client/internal/metrics/infra/README.md` |
| `D` | `client/internal/metrics/infra/docker-compose.yml` |
| `M` | `client/internal/metrics/infra/grafana/provisioning/datasources/influxdb.yml` |
| `D` | `client/internal/metrics/infra/ingest/Dockerfile` |
| `M` | `client/link/README.md` |
| `D` | `client/netbird-entrypoint.sh` |
| `D` | `client/test/json-socket-docker.sh` |
| `D` | `client/testutil/privileged/runner_test.go` |
| `M` | `client/ui/Taskfile.yml` |
| `M` | `client/ui/build/Taskfile.yml` |
| `M` | `client/ui/build/darwin/Taskfile.yml` |
| `D` | `client/ui/build/docker/Dockerfile.cross` |
| `D` | `client/ui/build/docker/Dockerfile.server` |
| `M` | `client/ui/build/linux/Taskfile.yml` |
| `M` | `client/ui/build/windows/Taskfile.yml` |
| `D` | `combined/Dockerfile` |
| `D` | `combined/Dockerfile.multistage` |
| `D` | `combined/Dockerfile.ubi` |
| `A` | `docs/ha-parity/docker-entrypoints.md` |
| `D` | `e2e/harness/Dockerfile.client` |
| `D` | `e2e/harness/Dockerfile.nblink` |
| `D` | `management/Dockerfile` |
| `D` | `management/Dockerfile.multistage` |
| `D` | `management/Dockerfile.ubi` |
| `D` | `proxy/Dockerfile` |
| `D` | `proxy/Dockerfile.multistage` |
| `D` | `proxy/Dockerfile.ubi` |
| `D` | `relay/Dockerfile` |
| `D` | `relay/Dockerfile.ubi` |
| `M` | `release_files/skip-latest.sh` |
| `D` | `signal/Dockerfile` |
| `D` | `signal/Dockerfile.ubi` |
| `D` | `upload-server/Dockerfile` |
| `D` | `upload-server/Dockerfile.release` |

## Go dependency locks

The Go module manifests pin grpc-go `v1.86.0` and go-redis `v9.24.1`, align their transitive dependencies, and remove the container-backed test harness libraries.

| Status | Repository path |
| --- | --- |
| `M` | `go.mod` |
| `M` | `go.sum` |

## Combined service entry point

Combined startup consumes file-backed HA, edge, and TURN configuration, wires it into the enabled service roles and validates private listener and proxy trust boundaries. Regression files cover both protected inputs and legacy configuration behavior.

| Status | Repository path |
| --- | --- |
| `M` | `combined/cmd/config.go` |
| `M` | `combined/cmd/config_env_test.go` |
| `M` | `combined/cmd/config_test.go` |
| `A` | `combined/cmd/edge_test.go` |
| `M` | `combined/cmd/root.go` |
| `M` | `combined/config.yaml.example` |

## Management startup, configuration and admin CLI

Standalone and Combined entry points use consistent PostgreSQL, Redis, trusted-proxy and TURN settings. HA receivers derive a common encrypted RPC identity from the durable deployment authority and protected shared secret. The admin token CLI uses the configured authority store.

| Status | Repository path |
| --- | --- |
| `M` | `management/README.md` |
| `A` | `management/cmd/edge_test.go` |
| `M` | `management/cmd/management.go` |
| `A` | `management/cmd/management_listener_test.go` |
| `M` | `management/cmd/token/token.go` |
| `M` | `management/cmd/token/token_test.go` |
| `M` | `management/internals/server/boot.go` |
| `M` | `management/internals/server/config/config.go` |
| `A` | `management/internals/server/config/ha.go` |
| `A` | `management/internals/server/config/ha_test.go` |
| `A` | `management/internals/server/config/listener.go` |
| `A` | `management/internals/server/config/reverse_proxy.go` |
| `A` | `management/internals/server/config/turn.go` |
| `A` | `management/internals/server/config/turn_test.go` |
| `M` | `management/internals/server/controllers.go` |
| `A` | `management/internals/server/management_ha.go` |
| `A` | `management/internals/server/management_transport_key_test.go` |
| `M` | `management/internals/server/mcp.go` |
| `M` | `management/internals/server/modules.go` |
| `M` | `management/internals/server/realip_test.go` |
| `M` | `management/internals/server/server.go` |
| `M` | `management/internals/shared/db/open.go` |
| `M` | `management/internals/shared/db/timeout_test.go` |

## Management persistence, liveness and map propagation

Management uses durable PostgreSQL ownership for peer streams and ephemeral leases. Account and map changes propagate through committed revision state with Redis as a notification transport. Store and map tests check migration, cleanup, peer replacement and reconvergence.

| Status | Repository path |
| --- | --- |
| `M` | `management/internals/controllers/network_map/controller/controller.go` |
| `A` | `management/internals/controllers/network_map/controller/ha_map_view.go` |
| `A` | `management/internals/controllers/network_map/controller/ha_map_view_test.go` |
| `A` | `management/internals/controllers/network_map/controller/ha_updates.go` |
| `M` | `management/internals/controllers/network_map/update_channel/updatechannel.go` |
| `M` | `management/internals/modules/peers/ephemeral/manager/ephemeral.go` |
| `M` | `management/internals/modules/peers/ephemeral/manager/ephemeral_test.go` |
| `M` | `management/internals/modules/peers/manager.go` |
| `M` | `management/internals/modules/peers/manager_test.go` |
| `M` | `management/internals/network_map_db/factory/db_store.go` |
| `M` | `management/server/account.go` |
| `M` | `management/server/account_test.go` |
| `M` | `management/server/migration/migration_test.go` |
| `M` | `management/server/peer.go` |
| `M` | `management/server/peer_test.go` |
| `M` | `management/server/store/sql_store_account.go` |
| `M` | `management/server/store/sql_store_account_test.go` |
| `A` | `management/server/store/sql_store_ephemeral.go` |
| `A` | `management/server/store/sql_store_ephemeral_test.go` |
| `M` | `management/server/store/sql_store_get_account_test.go` |
| `M` | `management/server/store/sql_store_peer.go` |
| `M` | `management/server/store/sql_store_peer_connection.go` |
| `M` | `management/server/store/sql_store_peer_test.go` |
| `M` | `management/server/store/sql_store_personal_access_token_test.go` |
| `M` | `management/server/store/sql_store_proxy.go` |
| `M` | `management/server/store/sql_store_proxy_access_token.go` |
| `M` | `management/server/store/sql_store_test.go` |
| `M` | `management/server/store/sqlstore_bench_test.go` |
| `M` | `management/server/store/store.go` |
| `M` | `management/server/store/store_mock.go` |
| `M` | `management/server/testutil/store.go` |
| `D` | `management/server/testutil/store_ios.go` |
| `M` | `management/server/types/peer.go` |
| `M` | `management/server/types/proxy_access_token.go` |
| `M` | `management/server/types/proxy_access_token_test.go` |

## Management RPC, Proxy authorization and credential issuance

The gRPC changes cover session ownership, login admission, bounded peer-stream updates and peer disconnect, Proxy authorization and single-use claims, and time-limited Relay and TURN credentials. Shared status handling serves the affected Management call paths.

| Status | Repository path |
| --- | --- |
| `M` | `management/internals/modules/reverseproxy/proxytoken/handler.go` |
| `M` | `management/internals/modules/reverseproxy/proxytoken/handler_test.go` |
| `A` | `management/internals/shared/grpc/ha_auth_test.go` |
| `A` | `management/internals/shared/grpc/ha_session.go` |
| `A` | `management/internals/shared/grpc/ha_session_test.go` |
| `M` | `management/internals/shared/grpc/loginfilter.go` |
| `M` | `management/internals/shared/grpc/loginfilter_test.go` |
| `M` | `management/internals/shared/grpc/onetime_token.go` |
| `M` | `management/internals/shared/grpc/peer_update_handler.go` |
| `M` | `management/internals/shared/grpc/proxy.go` |
| `M` | `management/internals/shared/grpc/proxy_auth.go` |
| `A` | `management/internals/shared/grpc/proxy_auth_test.go` |
| `M` | `management/internals/shared/grpc/server.go` |
| `M` | `management/internals/shared/grpc/server_disconnect_test.go` |
| `M` | `management/internals/shared/grpc/single_use.go` |
| `M` | `management/internals/shared/grpc/token_mgr.go` |
| `M` | `management/internals/shared/grpc/token_mgr_test.go` |
| `M` | `shared/management/status/error.go` |

## Embedded identity, instance setup and Management HTTP

Management restores shared instance setup state across replicas. The embedded Dex change admits the first owner atomically against the shared identity store. Dex carries the PostgreSQL CA and optional client certificate paths into both storage and owner registration. HTTP wiring and tests exercise setup and scoped authorization through native entry points. The identity migration CLI prints file-backed Dashboard settings.

| Status | Repository path |
| --- | --- |
| `M` | `idp/dex/config.go` |
| `M` | `idp/dex/connector.go` |
| `A` | `idp/dex/postgres_tls_test.go` |
| `M` | `idp/dex/provider.go` |
| `M` | `idp/dex/provider_test.go` |
| `A` | `idp/dex/setup.go` |
| `A` | `idp/dex/setup_qemu_test.go` |
| `M` | `management/server/http/handler.go` |
| `M` | `management/server/http/handlers/instance/instance_handler.go` |
| `M` | `management/server/http/handlers/proxy/auth.go` |
| `M` | `management/server/idp/embedded.go` |
| `M` | `management/server/instance/manager.go` |
| `M` | `management/server/instance/manager_test.go` |
| `M` | `tools/idp-migrate/main.go` |

## Management caches, audit and delegated grants

Redis URL handling and shared-cache changes support protected configuration and atomic claims for delegated state. Activity and reverse-proxy access-log changes keep the relevant persistent stores compatible with the HA deployment and its tests.

| Status | Repository path |
| --- | --- |
| `A` | `management/internals/modules/mcpapi/grants_ha_test.go` |
| `M` | `management/internals/modules/mcpapi/grants_redis.go` |
| `M` | `management/internals/modules/mcpapi/grants_store_test.go` |
| `M` | `management/internals/modules/reverseproxy/accesslogs/manager/conn_test.go` |
| `M` | `management/internals/modules/reverseproxy/accesslogs/manager/repository_test.go` |
| `M` | `management/server/activity/store/migration_test.go` |
| `M` | `management/server/activity/store/sql_store.go` |
| `M` | `management/server/cache/idp_test.go` |
| `M` | `management/server/cache/memory.go` |
| `M` | `management/server/cache/redis.go` |
| `M` | `management/server/cache/redis_test.go` |
| `A` | `management/server/cache/redis_url.go` |
| `A` | `management/server/cache/redis_url_test.go` |
| `M` | `management/server/cache/store.go` |

## Signal ownership and distributed primitives

Signal uses expiring Redis leases, owner-scoped presence and authenticated transport envelopes to route across instances. Startup, readiness, cancellation and shutdown are explicit. Shared code provides the protected configuration, connection, transport and lock primitives and guards legacy configuration.

| Status | Repository path |
| --- | --- |
| `A` | `shared/distributed/config.go` |
| `A` | `shared/distributed/config_test.go` |
| `A` | `shared/distributed/files_other.go` |
| `A` | `shared/distributed/files_unix.go` |
| `A` | `shared/distributed/lock.go` |
| `A` | `shared/distributed/redis.go` |
| `A` | `shared/distributed/registry.go` |
| `A` | `shared/distributed/signal_envelope.go` |
| `A` | `shared/distributed/signal_envelope_test.go` |
| `A` | `shared/distributed/signal_transport.go` |
| `A` | `shared/legacyha/guard.go` |
| `A` | `shared/legacyha/guard_test.go` |
| `M` | `signal/README.md` |
| `M` | `signal/cmd/root.go` |
| `M` | `signal/cmd/run.go` |
| `M` | `signal/cmd/run_test.go` |
| `M` | `signal/peer/peer.go` |
| `A` | `signal/peer/send_context_test.go` |
| `A` | `signal/server/ha.go` |
| `A` | `signal/server/ha_health.go` |
| `A` | `signal/server/ha_health_test.go` |
| `M` | `signal/server/peer_auth_test.go` |
| `M` | `signal/server/signal.go` |

## Relay listeners, readiness and forwarding trust

Standalone Relay uses a protected authentication input and exposes local readiness independently of its public route. Forwarded client identity is accepted from configured immediate proxies. Listener, benchmark and health tests cover the changed launch and trust paths.

| Status | Repository path |
| --- | --- |
| `M` | `relay/cmd/env.go` |
| `M` | `relay/cmd/root.go` |
| `A` | `relay/cmd/secret_file_test.go` |
| `M` | `relay/healthcheck/healthcheck.go` |
| `A` | `relay/healthcheck/readiness_test.go` |
| `A` | `relay/server/listener/ws/forwarded_test.go` |
| `M` | `relay/server/listener/ws/listener.go` |
| `M` | `relay/test/benchmark_test.go` |
| `M` | `trustedproxy/trustedproxy.go` |

## Native installer, edge, Dashboard and systemd

Native profiles, verified artifact locks, service units and the installer replace the removed container setup and migration paths. Traefik uses checked file-provider configuration. The separately pinned Dashboard build supplies a file-backed public configuration, static export, license notices and browser fixtures. TURN configuration and its operating procedure are documented with the native installation.

| Status | Repository path |
| --- | --- |
| `A` | `infrastructure_files/README.md` |
| `D` | `infrastructure_files/base.setup.env` |
| `D` | `infrastructure_files/configure.sh` |
| `D` | `infrastructure_files/docker-compose.yml.tmpl` |
| `D` | `infrastructure_files/docker-compose.yml.tmpl.traefik` |
| `D` | `infrastructure_files/getting-started-enterprise.sh` |
| `D` | `infrastructure_files/getting-started-with-dex.sh` |
| `D` | `infrastructure_files/getting-started-with-zitadel.sh` |
| `M` | `infrastructure_files/getting-started.sh` |
| `D` | `infrastructure_files/migrate-to-enterprise.sh` |
| `D` | `infrastructure_files/migrate.sh` |
| `A` | `infrastructure_files/native/INSTALLER.md` |
| `A` | `infrastructure_files/native/TURN.md` |
| `A` | `infrastructure_files/native/activation.py` |
| `A` | `infrastructure_files/native/dashboard/README.md` |
| `A` | `infrastructure_files/native/dashboard/browser-debian-lock.json` |
| `A` | `infrastructure_files/native/dashboard/build.py` |
| `A` | `infrastructure_files/native/dashboard/netbird-dashboard.service` |
| `A` | `infrastructure_files/native/dashboard/prepare-browser.py` |
| `A` | `infrastructure_files/native/dashboard/public.example.json` |
| `A` | `infrastructure_files/native/dashboard/serve.py` |
| `A` | `infrastructure_files/native/dashboard/upstream.patch` |
| `A` | `infrastructure_files/native/edge.example.json` |
| `A` | `infrastructure_files/native/edge.py` |
| `A` | `infrastructure_files/native/edge.runtime.example.json` |
| `A` | `infrastructure_files/native/install.example.json` |
| `A` | `infrastructure_files/native/install.py` |
| `A` | `infrastructure_files/native/postgresql.example.json` |
| `A` | `infrastructure_files/native/postgresql.py` |
| `A` | `infrastructure_files/native/runtime.example.json` |
| `A` | `infrastructure_files/native/services.py` |
| `A` | `infrastructure_files/native/sources.lock.json` |
| `A` | `infrastructure_files/native/systemd/native.service.in` |
| `D` | `infrastructure_files/setup.env.example` |
| `D` | `infrastructure_files/tests/setup.env` |
| `D` | `infrastructure_files/tests/test-getting-started-enterprise.sh` |
| `D` | `infrastructure_files/tests/test-getting-started-networks.sh` |
| `D` | `infrastructure_files/tests/test-getting-started.sh` |

## Donor test harness and native service fixtures

The affected Agent Network, MCP, remote-job, reverse-proxy, network-map and upload cases use native process and store fixtures. The harness and sample artifact manifest document guest execution and build prerequisites.

| Status | Repository path |
| --- | --- |
| `A` | `e2e/README.md` |
| `M` | `e2e/agentnetwork/account_delete_test.go` |
| `M` | `e2e/agentnetwork/agent_config_test.go` |
| `M` | `e2e/agentnetwork/bootstrap_test.go` |
| `M` | `e2e/agentnetwork/chat_test.go` |
| `M` | `e2e/agentnetwork/credential_check_live_test.go` |
| `M` | `e2e/agentnetwork/custom_pricing_test.go` |
| `M` | `e2e/agentnetwork/discovery_live_test.go` |
| `M` | `e2e/agentnetwork/discovery_multipolicy_test.go` |
| `M` | `e2e/agentnetwork/error_attribution_test.go` |
| `M` | `e2e/agentnetwork/gateway_protocol_test.go` |
| `M` | `e2e/agentnetwork/gateway_review_test.go` |
| `M` | `e2e/agentnetwork/guardrail_block_test.go` |
| `M` | `e2e/agentnetwork/guardrail_declared_ids_test.go` |
| `M` | `e2e/agentnetwork/guardrail_groupswitch_test.go` |
| `M` | `e2e/agentnetwork/guardrail_multipolicy_test.go` |
| `M` | `e2e/agentnetwork/guardrail_pergroup_providers_test.go` |
| `M` | `e2e/agentnetwork/guardrail_test.go` |
| `M` | `e2e/agentnetwork/main_test.go` |
| `M` | `e2e/agentnetwork/management_test.go` |
| `M` | `e2e/agentnetwork/nblink_test.go` |
| `M` | `e2e/agentnetwork/settings_bootstrap_test.go` |
| `M` | `e2e/agentnetwork/settings_cluster_validation_test.go` |
| `M` | `e2e/agentnetwork/skiptls_test.go` |
| `M` | `e2e/agentnetwork/streaming_test.go` |
| `M` | `e2e/agentnetwork/vllm_test.go` |
| `A` | `e2e/artifacts.example.json` |
| `M` | `e2e/harness/agentnetwork.go` |
| `M` | `e2e/harness/bootstrap.go` |
| `M` | `e2e/harness/browser.go` |
| `M` | `e2e/harness/cert.go` |
| `M` | `e2e/harness/client.go` |
| `M` | `e2e/harness/combined.go` |
| `M` | `e2e/harness/config.go` |
| `M` | `e2e/harness/doc.go` |
| `M` | `e2e/harness/http_upstream.go` |
| `A` | `e2e/harness/native.go` |
| `M` | `e2e/harness/nblink.go` |
| `A` | `e2e/harness/nginx.go` |
| `M` | `e2e/harness/options_test.go` |
| `M` | `e2e/harness/paths.go` |
| `M` | `e2e/harness/proxy.go` |
| `M` | `e2e/harness/upstream.go` |
| `M` | `e2e/harness/vllm.go` |
| `M` | `e2e/mcp/README.md` |
| `M` | `e2e/mcp/main_test.go` |
| `M` | `e2e/mcp/oauth_client_test.go` |
| `M` | `e2e/mcp/oauth_test.go` |
| `M` | `e2e/mcp/pat_test.go` |
| `M` | `e2e/remotejobs/main_test.go` |
| `M` | `e2e/remotejobs/remotejobs_test.go` |
| `M` | `e2e/reverseproxy/README.md` |
| `M` | `e2e/reverseproxy/main_test.go` |
| `M` | `e2e/reverseproxy/target_access_control_test.go` |
| `M` | `integration_tests/management/network_map_db/main_test.go` |
| `M` | `integration_tests/management/network_map_db/pg_test_store.go` |
| `M` | `integration_tests/management/network_map_db/sqlite_test_store.go` |
| `M` | `upload-server/server/s3_test.go` |

## QEMU runner, topologies and compatibility regressions

The fork adds pinned Debian and Ubuntu image manifests, the native guest runner, and QEMU topologies and probes. The regressions exercise real startup, encrypted enrollment, permissions, native stores, transports, failover, upgrade and restore under QEMU where recorded.

| Status | Repository path |
| --- | --- |
| `A` | `tests/integration/README.md` |
| `A` | `tests/integration/guest/README.md` |
| `A` | `tests/integration/guest/STAGE02.md` |
| `A` | `tests/integration/guest/STAGE03.md` |
| `A` | `tests/integration/guest/STAGE04.md` |
| `A` | `tests/integration/guest/STAGE05.md` |
| `A` | `tests/integration/guest/STAGE06.md` |
| `A` | `tests/integration/guest/STAGE07.md` |
| `A` | `tests/integration/guest/STAGE08.md` |
| `A` | `tests/integration/guest/dashboard_browser.py` |
| `A` | `tests/integration/guest/ha_lease/client_test.go` |
| `A` | `tests/integration/guest/ha_lease/combined_tls_test.go` |
| `A` | `tests/integration/guest/ha_lease/lease_test.go` |
| `A` | `tests/integration/guest/ha_lease/redis_test.go` |
| `A` | `tests/integration/guest/ha_lease/signal_tls_test.go` |
| `A` | `tests/integration/guest/installer_postgres.py` |
| `A` | `tests/integration/guest/json_socket.py` |
| `A` | `tests/integration/guest/legacy_ha.py` |
| `A` | `tests/integration/guest/managementha/management_ha_test.go` |
| `A` | `tests/integration/guest/mesh.py` |
| `A` | `tests/integration/guest/native-stores.example.json` |
| `A` | `tests/integration/guest/native_stores.py` |
| `A` | `tests/integration/guest/remote_postgresql.py` |
| `A` | `tests/integration/guest/run_go_suite.py` |
| `A` | `tests/integration/guest/signalha/signal_ha_test.go` |
| `A` | `tests/integration/guest/smoke.example.json` |
| `A` | `tests/integration/guest/stage01.py` |
| `A` | `tests/integration/guest/stage02-upgrade.example.json` |
| `A` | `tests/integration/guest/stage02.example.json` |
| `A` | `tests/integration/guest/stage02.py` |
| `A` | `tests/integration/guest/stage03.example.json` |
| `A` | `tests/integration/guest/stage03.py` |
| `A` | `tests/integration/guest/stage03_lifecycle.py` |
| `A` | `tests/integration/guest/stage03_postgres_app.py` |
| `A` | `tests/integration/guest/stage03_transport.example.json` |
| `A` | `tests/integration/guest/stage03_transport.py` |
| `A` | `tests/integration/guest/stage04-primitives.example.json` |
| `A` | `tests/integration/guest/stage04_signal.example.json` |
| `A` | `tests/integration/guest/stage04_signal.py` |
| `A` | `tests/integration/guest/stage05-stores.example.json` |
| `A` | `tests/integration/guest/stage05-support.example.json` |
| `A` | `tests/integration/guest/stage05_management.example.json` |
| `A` | `tests/integration/guest/stage05_management.py` |
| `A` | `tests/integration/guest/stage05_standalone.py` |
| `A` | `tests/integration/guest/stage06-trust.example.json` |
| `A` | `tests/integration/guest/stage06_dashboard.py` |
| `A` | `tests/integration/guest/stage06_edge.example.json` |
| `A` | `tests/integration/guest/stage06_edge.py` |
| `A` | `tests/integration/guest/stage06_edge_install.py` |
| `A` | `tests/integration/guest/stage06_peer.py` |
| `A` | `tests/integration/guest/stage06_standalone.py` |
| `A` | `tests/integration/guest/stage06_turn.py` |
| `A` | `tests/integration/guest/stage06standalone/standalone_test.go` |
| `A` | `tests/integration/guest/stage07-dex.example.json` |
| `A` | `tests/integration/guest/stage07-store.example.json` |
| `A` | `tests/integration/guest/stage07_activation.py` |
| `A` | `tests/integration/guest/stage07_proxy_token.py` |
| `A` | `tests/integration/guest/stage07_upgrade.py` |
| `A` | `tests/integration/guest/stage07proxy/main.go` |
| `A` | `tests/integration/guest/stage08-focused.example.json` |
| `A` | `tests/integration/guest/stage08_ha.py` |
| `A` | `tests/integration/guest/transport/transport_test.go` |
| `A` | `tests/integration/guest/turnprobe/turn_test.go` |
| `A` | `tests/integration/guest/ubuntu_postgresql_client.py` |
| `A` | `tests/integration/guest/ubuntu_remote_installer.py` |
| `A` | `tests/integration/guest/version_probe.py` |
| `A` | `tests/integration/guest/versions.example.json` |
| `A` | `tests/integration/qemu/debian13-amd64.image.sha256` |
| `A` | `tests/integration/qemu/ha-layout.plan.json` |
| `A` | `tests/integration/qemu/native-installer.example.json` |
| `A` | `tests/integration/qemu/run.py` |
| `A` | `tests/integration/qemu/self-check.example.json` |
| `A` | `tests/integration/qemu/smoke.example.json` |
| `A` | `tests/integration/qemu/stage04-primitives.example.json` |
| `A` | `tests/integration/qemu/stage04.example.json` |
| `A` | `tests/integration/qemu/stage05-standalone.example.json` |
| `A` | `tests/integration/qemu/stage05-support.example.json` |
| `A` | `tests/integration/qemu/stage05.example.json` |
| `A` | `tests/integration/qemu/stage06-dashboard.example.json` |
| `A` | `tests/integration/qemu/stage06-edge-install.example.json` |
| `A` | `tests/integration/qemu/stage06-standalone.example.json` |
| `A` | `tests/integration/qemu/stage06-trust.example.json` |
| `A` | `tests/integration/qemu/stage06-turn.example.json` |
| `A` | `tests/integration/qemu/stage06.example.json` |
| `A` | `tests/integration/qemu/stage07-activation.example.json` |
| `A` | `tests/integration/qemu/stage07-dex.example.json` |
| `A` | `tests/integration/qemu/stage07-store.example.json` |
| `A` | `tests/integration/qemu/stage07-upgrade.example.json` |
| `A` | `tests/integration/qemu/stage08-compatibility.example.json` |
| `A` | `tests/integration/qemu/stage08-donor-e2e.example.json` |
| `A` | `tests/integration/qemu/stage08-focused.example.json` |
| `A` | `tests/integration/qemu/stage08-ha.example.json` |
| `A` | `tests/integration/qemu/two-node.example.json` |
| `A` | `tests/integration/qemu/ubuntu-remote-postgresql-tls.example.json` |
| `A` | `tests/integration/qemu/ubuntu26-amd64.image.sha256` |

## Parity, review and operations documentation

The fork documents provenance, migration paths, verified execution scope and remaining QA. The first-party review and legacy disposition reconciliation cite the evidence for each changed boundary.

| Status | Repository path |
| --- | --- |
| `A` | `ALTERATIONS.md` |
| `A` | `README_FORK.md` |
| `A` | `docs/BUILD_DEPLOY.md` |
| `A` | `docs/REBASE_GUIDE.md` |
| `A` | `docs/TESTING.md` |
| `A` | `docs/ha-parity/defect-ledger.md` |
| `A` | `docs/ha-parity/evidence/ubuntu-postgresql-tls/action-01-postgresql.log` |
| `A` | `docs/ha-parity/evidence/ubuntu-postgresql-tls/action-02-ubuntu-installer.log` |
| `A` | `docs/ha-parity/evidence/ubuntu-postgresql-tls/action-03-ubuntu-installer.log` |
| `A` | `docs/ha-parity/evidence/ubuntu-postgresql-tls/action-04-postgresql.log` |
| `A` | `docs/ha-parity/evidence/ubuntu-postgresql-tls/debian-packages.lock.tsv` |
| `A` | `docs/ha-parity/evidence/ubuntu-postgresql-tls/run.json` |
| `A` | `docs/ha-parity/evidence/ubuntu-postgresql-tls/ubuntu-packages.lock.tsv` |
| `A` | `docs/ha-parity/feature-contracts.md` |
| `A` | `docs/ha-parity/fork-path-disposition.md` |
| `A` | `docs/ha-parity/licenses-v0.85.1.md` |
| `A` | `docs/ha-parity/native-edge-trust.md` |
| `A` | `docs/ha-parity/stage02-contracts.md` |
| `A` | `docs/ha-parity/stage02-divergence.tsv` |
| `A` | `docs/ha-parity/stage03-dependencies.md` |
| `A` | `docs/ha-parity/stage03-postgresql.md` |
| `A` | `docs/ha-parity/stage04-envelope.md` |
| `A` | `docs/ha-parity/stage04-locks.md` |
| `A` | `docs/ha-parity/stage04-signal-configuration.md` |
| `A` | `docs/ha-parity/stage05-management-ha.md` |
| `A` | `docs/ha-parity/stage05-map-projection.md` |
| `A` | `docs/ha-parity/stage05-proxy-tokens.md` |
| `A` | `docs/ha-parity/stage06-edge.md` |
| `A` | `docs/ha-parity/stage07-review.md` |
| `A` | `docs/ha-parity/stage07-upgrade.md` |
| `A` | `docs/ha-parity/stage08-coverage.md` |
| `A` | `docs/ha-parity/stage08-dependencies.md` |
| `A` | `docs/ha-parity/stage08-evidence.md` |
| `A` | `docs/ha-parity/stage08-runtime-dependencies.tsv` |
| `A` | `docs/ha-parity/ubuntu-remote-postgresql-tls.md` |
| `M` | `docs/testing-privileged.md` |
