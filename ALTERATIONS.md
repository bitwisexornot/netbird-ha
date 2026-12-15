<!-- ALTERATIONS.md|ALTERATIONS.md|rev 2.0.0 -->

# NetBird HA alterations

This inventory compares the complete fork with the tagged NetBird source, including earlier changes to HA, distribution, tests and licensing. The [identity cutover](docs/IDENTITY_CUTOVER.md) describes the breaking transition. The [qualification report](docs/QUALIFICATION-261215.md) distinguishes observed behavior from release work. See the [inherited fork reconciliation](docs/ha-parity/fork-path-disposition.md) and [license inventory](docs/ha-parity/licenses-v0.85.1.md) for historical context.

## Comparison basis

| Input | Verified identity |
| --- | --- |
| Donor revision | Annotated `v0.85.1` tag `cb2780ab4d6ccacabc82bf37a5dac83bc5168cd2`, commit `27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31` |
| Donor Git tree | `881592761860d8b9dbfbd3fbdb453a104b720ec4` |

The donor tree contains 3,797 tracked files. The comparison uses each Git path, blob and file mode. [Original donor tree](https://github.com/netbirdio/netbird/tree/v0.85.1)

`A` identifies an added path, `M` a modified path, `D` a deleted path, and `T` a file-type change. Modification includes file mode. Moves appear as deletion and addition at the archived and current paths.

| Scope | Added | Modified | Deleted | Type change | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| .devcontainer | 0 | 0 | 2 | 0 | 2 |
| .github | 3 | 8 | 31 | 0 | 42 |
| Project root | 2 | 11 | 2 | 0 | 15 |
| client | 25 | 62 | 33 | 0 | 120 |
| combined | 1 | 7 | 3 | 0 | 11 |
| docs | 38 | 1 | 0 | 0 | 39 |
| e2e | 4 | 44 | 8 | 0 | 56 |
| formatter | 0 | 1 | 0 | 0 | 1 |
| idp | 0 | 0 | 29 | 0 | 29 |
| infrastructure_files | 33 | 1 | 15 | 0 | 49 |
| integration_tests | 0 | 3 | 0 | 0 | 3 |
| management | 33 | 134 | 69 | 0 | 236 |
| proxy | 0 | 16 | 6 | 0 | 22 |
| relay | 3 | 5 | 2 | 0 | 10 |
| release_files | 0 | 1 | 0 | 0 | 1 |
| shared | 20 | 32 | 4 | 0 | 56 |
| signal | 4 | 7 | 2 | 0 | 13 |
| tests | 104 | 0 | 0 | 0 | 104 |
| tools | 4 | 0 | 4 | 0 | 8 |
| trustedproxy | 0 | 1 | 0 | 0 | 1 |
| upload-server | 0 | 1 | 2 | 0 | 3 |
| **All paths** | 274 | 335 | 212 | 0 | 821 |

## .devcontainer

| Change | Path |
| --- | --- |
| `D` | `.devcontainer/Dockerfile` |
| `D` | `.devcontainer/devcontainer.json` |

## .github

| Change | Path |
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

## Project root

| Change | Path |
| --- | --- |
| `D` | `.dockerignore` |
| `D` | `.dockerignore-client` |
| `M` | `.goreleaser.yaml` |
| `M` | `.goreleaser_ui.yaml` |
| `M` | `.goreleaser_ui_darwin.yaml` |
| `M` | `.goreleaser_ui_gtk3.yaml` |
| `M` | `.goreleaser_ui_linux_arm64.yaml` |
| `M` | `AGENTS.md` |
| `A` | `ALTERATIONS.md` |
| `M` | `CONTRIBUTING.md` |
| `M` | `Makefile` |
| `M` | `README.md` |
| `A` | `README_FORK.md` |
| `M` | `go.mod` |
| `M` | `go.sum` |

## client

| Change | Path |
| --- | --- |
| `D` | `client/Dockerfile` |
| `D` | `client/Dockerfile-nblink` |
| `D` | `client/Dockerfile-rootless` |
| `D` | `client/Dockerfile-rootless.ubi` |
| `A` | `client/PORTAL.md` |
| `A` | `client/android/app-integration/LICENSE` |
| `A` | `client/android/app-integration/README.md` |
| `A` | `client/android/app-integration/abi.sha256` |
| `A` | `client/android/app-integration/native-portal.patch` |
| `M` | `client/android/client.go` |
| `A` | `client/android/keystore_android.go` |
| `M` | `client/android/login.go` |
| `M` | `client/android/session.go` |
| `M` | `client/android/ssh_client.go` |
| `M` | `client/cmd/expose.go` |
| `M` | `client/cmd/login.go` |
| `A` | `client/cmd/portal.go` |
| `M` | `client/cmd/testutil_test.go` |
| `M` | `client/cmd/up.go` |
| `M` | `client/embed/embed.go` |
| `M` | `client/embed/embed_test.go` |
| `D` | `client/internal/auth/account_match_test.go` |
| `M` | `client/internal/auth/auth.go` |
| `M` | `client/internal/auth/auth_test.go` |
| `D` | `client/internal/auth/device_flow.go` |
| `D` | `client/internal/auth/device_flow_test.go` |
| `D` | `client/internal/auth/oauth.go` |
| `D` | `client/internal/auth/pending_flow.go` |
| `D` | `client/internal/auth/pkce_flow.go` |
| `D` | `client/internal/auth/pkce_flow_other.go` |
| `D` | `client/internal/auth/pkce_flow_test.go` |
| `D` | `client/internal/auth/pkce_flow_windows.go` |
| `D` | `client/internal/auth/pkce_flow_windows_test.go` |
| `A` | `client/internal/auth/receipt_test.go` |
| `D` | `client/internal/auth/util.go` |
| `D` | `client/internal/auth/util_test.go` |
| `M` | `client/internal/connect.go` |
| `M` | `client/internal/daemonaddr/pipe.go` |
| `M` | `client/internal/engine.go` |
| `M` | `client/internal/engine_authsession.go` |
| `M` | `client/internal/engine_privileged_test.go` |
| `M` | `client/internal/engine_ssh.go` |
| `M` | `client/internal/ipcauth/authz_gate_test.go` |
| `M` | `client/internal/ipcauth/creds_unix.go` |
| `M` | `client/internal/ipcauth/creds_windows.go` |
| `M` | `client/internal/ipcauth/identity.go` |
| `D` | `client/internal/metrics/infra/.env.example` |
| `M` | `client/internal/metrics/infra/README.md` |
| `D` | `client/internal/metrics/infra/docker-compose.yml` |
| `M` | `client/internal/metrics/infra/grafana/provisioning/datasources/influxdb.yml` |
| `D` | `client/internal/metrics/infra/ingest/Dockerfile` |
| `A` | `client/internal/peer_lease.go` |
| `A` | `client/internal/peer_lease_test.go` |
| `A` | `client/internal/portal/input.go` |
| `A` | `client/internal/portal/input_linux.go` |
| `A` | `client/internal/portal/input_other.go` |
| `A` | `client/internal/portal/input_windows.go` |
| `A` | `client/internal/portal/session.go` |
| `A` | `client/internal/portal/session_test.go` |
| `A` | `client/internal/portal/site.go` |
| `A` | `client/internal/portal/site_mobile.go` |
| `A` | `client/internal/portal/site_unix.go` |
| `A` | `client/internal/portal/site_windows.go` |
| `M` | `client/internal/profilemanager/config.go` |
| `M` | `client/internal/profilemanager/config_would_change_test.go` |
| `A` | `client/internal/profilemanager/key_wrap.go` |
| `A` | `client/internal/profilemanager/key_wrap_android.go` |
| `A` | `client/internal/profilemanager/key_wrap_windows.go` |
| `M` | `client/internal/profilemanager/profilemanager_test.go` |
| `M` | `client/internal/profilemanager/service.go` |
| `D` | `client/internal/templates/embed.go` |
| `D` | `client/internal/templates/pkce-auth-msg.html` |
| `D` | `client/internal/templates/pkce_auth_msg_test.go` |
| `M` | `client/ios/NetBirdSDK/client.go` |
| `M` | `client/ios/NetBirdSDK/login.go` |
| `M` | `client/link/README.md` |
| `M` | `client/link/auth.go` |
| `M` | `client/link/auth_test.go` |
| `M` | `client/link/cmd/nblink/main.go` |
| `M` | `client/mobile/profile_lifecycle_test.go` |
| `M` | `client/mobile/profile_manager.go` |
| `M` | `client/mobile/profile_manager_mdm_test.go` |
| `D` | `client/netbird-entrypoint.sh` |
| `M` | `client/proto/daemon.pb.go` |
| `M` | `client/proto/daemon.proto` |
| `M` | `client/proto/daemon_grpc.pb.go` |
| `D` | `client/server/jwt_cache.go` |
| `D` | `client/server/jwt_cache_test.go` |
| `D` | `client/server/login_account_test.go` |
| `M` | `client/server/login_outcome_test.go` |
| `A` | `client/server/native_handoff.go` |
| `A` | `client/server/native_handoff_test.go` |
| `M` | `client/server/server.go` |
| `M` | `client/server/server_connect_test.go` |
| `D` | `client/server/server_jwt_test.go` |
| `M` | `client/server/server_privileged_test.go` |
| `M` | `client/ssh/common.go` |
| `D` | `client/ssh/proxy/proxy_privileged_test.go` |
| `M` | `client/ssh/server/jwt_test.go` |
| `M` | `client/ssh/server/server.go` |
| `D` | `client/test/json-socket-docker.sh` |
| `D` | `client/testutil/privileged/runner_test.go` |
| `M` | `client/ui/Taskfile.yml` |
| `M` | `client/ui/authsession/service.go` |
| `M` | `client/ui/build/Taskfile.yml` |
| `M` | `client/ui/build/darwin/Taskfile.yml` |
| `D` | `client/ui/build/docker/Dockerfile.cross` |
| `D` | `client/ui/build/docker/Dockerfile.server` |
| `M` | `client/ui/build/linux/Taskfile.yml` |
| `M` | `client/ui/build/windows/Taskfile.yml` |
| `M` | `client/ui/frontend/WAILS-API.md` |
| `M` | `client/ui/frontend/src/app.tsx` |
| `M` | `client/ui/frontend/src/lib/connection.ts` |
| `D` | `client/ui/frontend/src/modules/login/LoginWaitingForBrowserDialog.tsx` |
| `M` | `client/ui/frontend/src/modules/session/SessionExpirationDialog.tsx` |
| `M` | `client/ui/services/connection.go` |
| `M` | `client/ui/services/windowmanager.go` |
| `M` | `client/ui/tray_session.go` |
| `M` | `client/wasm/cmd/main.go` |
| `M` | `client/wasm/internal/ssh/client.go` |

## combined

| Change | Path |
| --- | --- |
| `D` | `combined/Dockerfile` |
| `D` | `combined/Dockerfile.multistage` |
| `D` | `combined/Dockerfile.ubi` |
| `M` | `combined/cmd/admin.go` |
| `M` | `combined/cmd/admin_config_test.go` |
| `M` | `combined/cmd/config.go` |
| `M` | `combined/cmd/config_env_test.go` |
| `M` | `combined/cmd/config_test.go` |
| `A` | `combined/cmd/edge_test.go` |
| `M` | `combined/cmd/root.go` |
| `M` | `combined/config.yaml.example` |

## docs

| Change | Path |
| --- | --- |
| `A` | `docs/BUILD_DEPLOY.md` |
| `A` | `docs/IDENTITY_CUTOVER.md` |
| `A` | `docs/IDENTITY_TRUST.md` |
| `A` | `docs/QUALIFICATION-261215.md` |
| `A` | `docs/REBASE_GUIDE.md` |
| `A` | `docs/TESTING.md` |
| `A` | `docs/combined-261215.tsv` |
| `A` | `docs/ha-parity/defect-ledger.md` |
| `A` | `docs/ha-parity/docker-entrypoints.md` |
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

## e2e

| Change | Path |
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
| `D` | `e2e/harness/Dockerfile.client` |
| `D` | `e2e/harness/Dockerfile.nblink` |
| `M` | `e2e/harness/agentnetwork.go` |
| `M` | `e2e/harness/bootstrap.go` |
| `D` | `e2e/harness/browser.go` |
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
| `D` | `e2e/mcp/README.md` |
| `D` | `e2e/mcp/main_test.go` |
| `D` | `e2e/mcp/oauth_client_test.go` |
| `D` | `e2e/mcp/oauth_test.go` |
| `D` | `e2e/mcp/pat_test.go` |
| `M` | `e2e/remotejobs/main_test.go` |
| `M` | `e2e/remotejobs/remotejobs_test.go` |
| `M` | `e2e/reverseproxy/README.md` |
| `M` | `e2e/reverseproxy/main_test.go` |
| `M` | `e2e/reverseproxy/target_access_control_test.go` |

## formatter

| Change | Path |
| --- | --- |
| `M` | `formatter/hook/hook.go` |

## idp

| Change | Path |
| --- | --- |
| `D` | `idp/dex/config.go` |
| `D` | `idp/dex/connector.go` |
| `D` | `idp/dex/connector_test.go` |
| `D` | `idp/dex/logrus_handler.go` |
| `D` | `idp/dex/provider.go` |
| `D` | `idp/dex/provider_test.go` |
| `D` | `idp/dex/sqlite_cgo.go` |
| `D` | `idp/dex/sqlite_nocgo.go` |
| `D` | `idp/dex/web/robots.txt` |
| `D` | `idp/dex/web/static/main.css` |
| `D` | `idp/dex/web/templates/approval.html` |
| `D` | `idp/dex/web/templates/device.html` |
| `D` | `idp/dex/web/templates/device_success.html` |
| `D` | `idp/dex/web/templates/error.html` |
| `D` | `idp/dex/web/templates/footer.html` |
| `D` | `idp/dex/web/templates/header.html` |
| `D` | `idp/dex/web/templates/home.html` |
| `D` | `idp/dex/web/templates/login.html` |
| `D` | `idp/dex/web/templates/logout.html` |
| `D` | `idp/dex/web/templates/oob.html` |
| `D` | `idp/dex/web/templates/password.html` |
| `D` | `idp/dex/web/templates/totp_verify.html` |
| `D` | `idp/dex/web/templates/webauthn_verify.html` |
| `D` | `idp/dex/web/themes/light/favicon.ico` |
| `D` | `idp/dex/web/themes/light/favicon.png` |
| `D` | `idp/dex/web/themes/light/logo.png` |
| `D` | `idp/dex/web/themes/light/styles.css` |
| `D` | `idp/dex/web/web.go` |
| `D` | `idp/sdk/sdk.go` |

## infrastructure_files

| Change | Path |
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
| `D` | `infrastructure_files/management.json.tmpl` |
| `D` | `infrastructure_files/migrate-to-enterprise.sh` |
| `D` | `infrastructure_files/migrate.sh` |
| `A` | `infrastructure_files/native/INSTALLER.md` |
| `A` | `infrastructure_files/native/TURN.md` |
| `A` | `infrastructure_files/native/activation.py` |
| `A` | `infrastructure_files/native/convert_identity.py` |
| `A` | `infrastructure_files/native/dashboard/README.md` |
| `A` | `infrastructure_files/native/dashboard/browser-debian-lock.json` |
| `A` | `infrastructure_files/native/dashboard/build.py` |
| `A` | `infrastructure_files/native/dashboard/netbird-dashboard.service` |
| `A` | `infrastructure_files/native/dashboard/netbird-portalguard.service` |
| `A` | `infrastructure_files/native/dashboard/portal_smoke.py` |
| `A` | `infrastructure_files/native/dashboard/portal_test.mjs` |
| `A` | `infrastructure_files/native/dashboard/portalguard.example.json` |
| `A` | `infrastructure_files/native/dashboard/portalguard/main.go` |
| `A` | `infrastructure_files/native/dashboard/prepare-browser.py` |
| `A` | `infrastructure_files/native/dashboard/public.example.json` |
| `A` | `infrastructure_files/native/dashboard/serve.py` |
| `A` | `infrastructure_files/native/dashboard/upstream.patch` |
| `A` | `infrastructure_files/native/edge.example.json` |
| `A` | `infrastructure_files/native/edge.py` |
| `A` | `infrastructure_files/native/edge.runtime.example.json` |
| `A` | `infrastructure_files/native/identity.example.json` |
| `A` | `infrastructure_files/native/install.example.json` |
| `A` | `infrastructure_files/native/install.py` |
| `A` | `infrastructure_files/native/management-ha.example.yaml` |
| `A` | `infrastructure_files/native/management.example.json` |
| `A` | `infrastructure_files/native/postgresql.example.json` |
| `A` | `infrastructure_files/native/postgresql.py` |
| `A` | `infrastructure_files/native/runtime.example.json` |
| `A` | `infrastructure_files/native/services.py` |
| `A` | `infrastructure_files/native/sources.lock.json` |
| `A` | `infrastructure_files/native/systemd/native.service.in` |
| `A` | `infrastructure_files/native/test_convert_identity.py` |
| `D` | `infrastructure_files/setup.env.example` |
| `D` | `infrastructure_files/tests/setup.env` |
| `D` | `infrastructure_files/tests/test-getting-started-enterprise.sh` |
| `D` | `infrastructure_files/tests/test-getting-started-networks.sh` |
| `D` | `infrastructure_files/tests/test-getting-started.sh` |

## integration_tests

| Change | Path |
| --- | --- |
| `M` | `integration_tests/management/network_map_db/main_test.go` |
| `M` | `integration_tests/management/network_map_db/pg_test_store.go` |
| `M` | `integration_tests/management/network_map_db/sqlite_test_store.go` |

## management

| Change | Path |
| --- | --- |
| `D` | `management/Dockerfile` |
| `D` | `management/Dockerfile.multistage` |
| `D` | `management/Dockerfile.ubi` |
| `M` | `management/README.md` |
| `M` | `management/cmd/admin.go` |
| `M` | `management/cmd/admin/admin.go` |
| `M` | `management/cmd/admin/admin_test.go` |
| `D` | `management/cmd/admin_config_test.go` |
| `A` | `management/cmd/edge_test.go` |
| `M` | `management/cmd/management.go` |
| `A` | `management/cmd/management_listener_test.go` |
| `M` | `management/cmd/management_test.go` |
| `M` | `management/cmd/root.go` |
| `M` | `management/cmd/token/token.go` |
| `M` | `management/cmd/token/token_test.go` |
| `M` | `management/internals/controllers/network_map/controller/controller.go` |
| `A` | `management/internals/controllers/network_map/controller/ha_map_view.go` |
| `A` | `management/internals/controllers/network_map/controller/ha_map_view_test.go` |
| `A` | `management/internals/controllers/network_map/controller/ha_updates.go` |
| `M` | `management/internals/controllers/network_map/update_channel/updatechannel.go` |
| `D` | `management/internals/modules/mcpapi/README.md` |
| `D` | `management/internals/modules/mcpapi/broker.go` |
| `D` | `management/internals/modules/mcpapi/broker_sdk_test.go` |
| `D` | `management/internals/modules/mcpapi/broker_test.go` |
| `D` | `management/internals/modules/mcpapi/catalog.go` |
| `D` | `management/internals/modules/mcpapi/challenge.go` |
| `D` | `management/internals/modules/mcpapi/challenge_test.go` |
| `D` | `management/internals/modules/mcpapi/consent.go` |
| `D` | `management/internals/modules/mcpapi/consent_test.go` |
| `D` | `management/internals/modules/mcpapi/discovery.go` |
| `D` | `management/internals/modules/mcpapi/discovery_test.go` |
| `D` | `management/internals/modules/mcpapi/dispatch.go` |
| `D` | `management/internals/modules/mcpapi/events.go` |
| `D` | `management/internals/modules/mcpapi/events_test.go` |
| `D` | `management/internals/modules/mcpapi/grants.go` |
| `D` | `management/internals/modules/mcpapi/grants_memory.go` |
| `D` | `management/internals/modules/mcpapi/grants_redis.go` |
| `D` | `management/internals/modules/mcpapi/grants_store_test.go` |
| `D` | `management/internals/modules/mcpapi/grants_test.go` |
| `D` | `management/internals/modules/mcpapi/mcpapi.go` |
| `D` | `management/internals/modules/mcpapi/mcpapi_test.go` |
| `D` | `management/internals/modules/mcpapi/openapi_test.go` |
| `D` | `management/internals/modules/mcpapi/schema.go` |
| `D` | `management/internals/modules/mcpapi/seal.go` |
| `D` | `management/internals/modules/mcpapi/server.go` |
| `D` | `management/internals/modules/mcpapi/source_test.go` |
| `D` | `management/internals/modules/mcpapi/templates/consent.html` |
| `D` | `management/internals/modules/mcpapi/templates/error.html` |
| `D` | `management/internals/modules/mcpapi/templates/layout.html` |
| `D` | `management/internals/modules/mcpapi/tenant.go` |
| `D` | `management/internals/modules/mcpapi/tokenauth.go` |
| `D` | `management/internals/modules/mcpapi/usage.go` |
| `D` | `management/internals/modules/mcpapi/usage_test.go` |
| `M` | `management/internals/modules/peers/ephemeral/manager/ephemeral.go` |
| `M` | `management/internals/modules/peers/ephemeral/manager/ephemeral_test.go` |
| `M` | `management/internals/modules/peers/manager.go` |
| `M` | `management/internals/modules/peers/manager_test.go` |
| `M` | `management/internals/modules/reverseproxy/accesslogs/manager/conn_test.go` |
| `M` | `management/internals/modules/reverseproxy/accesslogs/manager/repository_test.go` |
| `M` | `management/internals/modules/reverseproxy/proxytoken/handler.go` |
| `M` | `management/internals/modules/reverseproxy/proxytoken/handler_test.go` |
| `M` | `management/internals/modules/reverseproxy/service/manager/manager.go` |
| `M` | `management/internals/modules/reverseproxy/service/manager/manager_test.go` |
| `M` | `management/internals/modules/reverseproxy/service/service.go` |
| `M` | `management/internals/modules/reverseproxy/service/service_test.go` |
| `M` | `management/internals/network_map_db/factory/db_store.go` |
| `M` | `management/internals/network_map_db/pgsql/peer.go` |
| `M` | `management/internals/server/boot.go` |
| `M` | `management/internals/server/config/config.go` |
| `A` | `management/internals/server/config/ha.go` |
| `A` | `management/internals/server/config/ha_test.go` |
| `A` | `management/internals/server/config/listener.go` |
| `A` | `management/internals/server/config/reverse_proxy.go` |
| `A` | `management/internals/server/config/turn.go` |
| `A` | `management/internals/server/config/turn_test.go` |
| `M` | `management/internals/server/controllers.go` |
| `M` | `management/internals/server/grpc_extension.go` |
| `A` | `management/internals/server/identity_cutover.go` |
| `A` | `management/internals/server/management_ha.go` |
| `A` | `management/internals/server/management_transport_key_test.go` |
| `D` | `management/internals/server/mcp.go` |
| `D` | `management/internals/server/mcp_test.go` |
| `M` | `management/internals/server/modules.go` |
| `M` | `management/internals/server/realip_test.go` |
| `M` | `management/internals/server/server.go` |
| `M` | `management/internals/shared/db/open.go` |
| `M` | `management/internals/shared/db/timeout_test.go` |
| `A` | `management/internals/shared/grpc/admission.go` |
| `M` | `management/internals/shared/grpc/components_envelope_response.go` |
| `M` | `management/internals/shared/grpc/conversion.go` |
| `M` | `management/internals/shared/grpc/conversion_test.go` |
| `A` | `management/internals/shared/grpc/ha_auth_test.go` |
| `A` | `management/internals/shared/grpc/ha_session.go` |
| `A` | `management/internals/shared/grpc/ha_session_test.go` |
| `M` | `management/internals/shared/grpc/loginfilter.go` |
| `M` | `management/internals/shared/grpc/loginfilter_test.go` |
| `M` | `management/internals/shared/grpc/onetime_token.go` |
| `M` | `management/internals/shared/grpc/peer_update_handler.go` |
| `D` | `management/internals/shared/grpc/pkce_flow_test.go` |
| `M` | `management/internals/shared/grpc/proxy.go` |
| `M` | `management/internals/shared/grpc/proxy_auth.go` |
| `A` | `management/internals/shared/grpc/proxy_auth_test.go` |
| `M` | `management/internals/shared/grpc/proxy_credentials_test.go` |
| `M` | `management/internals/shared/grpc/proxy_group_access_test.go` |
| `M` | `management/internals/shared/grpc/proxy_test.go` |
| `M` | `management/internals/shared/grpc/server.go` |
| `M` | `management/internals/shared/grpc/server_disconnect_test.go` |
| `D` | `management/internals/shared/grpc/server_test.go` |
| `M` | `management/internals/shared/grpc/single_use.go` |
| `M` | `management/internals/shared/grpc/token_mgr.go` |
| `M` | `management/internals/shared/grpc/token_mgr_test.go` |
| `M` | `management/internals/shared/grpc/validate_session_test.go` |
| `M` | `management/server/account.go` |
| `M` | `management/server/account/manager.go` |
| `M` | `management/server/account/manager_mock.go` |
| `M` | `management/server/account_test.go` |
| `M` | `management/server/activity/codes.go` |
| `M` | `management/server/activity/store/migration_test.go` |
| `M` | `management/server/activity/store/sql_store.go` |
| `D` | `management/server/activity/store/sql_store_idp_migration.go` |
| `M` | `management/server/affected_peers_oldstate_test.go` |
| `M` | `management/server/affected_peers_property_test.go` |
| `M` | `management/server/affected_peers_router_paths_test.go` |
| `M` | `management/server/affected_peers_router_test.go` |
| `M` | `management/server/affected_peers_test.go` |
| `M` | `management/server/api/v1alpha1/users/users_handler.go` |
| `M` | `management/server/auth/manager.go` |
| `M` | `management/server/auth/manager_test.go` |
| `M` | `management/server/auth/session.go` |
| `M` | `management/server/auth/session_test.go` |
| `A` | `management/server/authority/authority_test.go` |
| `A` | `management/server/authority/fence.sql` |
| `A` | `management/server/authority/groups.go` |
| `A` | `management/server/authority/lease.go` |
| `A` | `management/server/authority/schema.go` |
| `A` | `management/server/authority/schema.sql` |
| `A` | `management/server/authority/store.go` |
| `A` | `management/server/authority/sweep.go` |
| `M` | `management/server/cache/idp_test.go` |
| `M` | `management/server/cache/memory.go` |
| `M` | `management/server/cache/redis.go` |
| `M` | `management/server/cache/redis_test.go` |
| `A` | `management/server/cache/redis_url.go` |
| `A` | `management/server/cache/redis_url_test.go` |
| `M` | `management/server/cache/store.go` |
| `A` | `management/server/credentials_retired_test.go` |
| `M` | `management/server/group_ipv6_test.go` |
| `M` | `management/server/http/handler.go` |
| `M` | `management/server/http/handlers/accounts/accounts_handler.go` |
| `M` | `management/server/http/handlers/accounts/accounts_handler_test.go` |
| `D` | `management/server/http/handlers/idp/idp_handler.go` |
| `D` | `management/server/http/handlers/idp/idp_handler_test.go` |
| `M` | `management/server/http/handlers/instance/instance_handler.go` |
| `M` | `management/server/http/handlers/instance/instance_handler_test.go` |
| `D` | `management/server/http/handlers/proxy/auth.go` |
| `D` | `management/server/http/handlers/proxy/auth_callback_integration_test.go` |
| `D` | `management/server/http/handlers/proxy/auth_test.go` |
| `M` | `management/server/http/handlers/setup_keys/setupkeys_handler.go` |
| `M` | `management/server/http/handlers/setup_keys/setupkeys_handler_test.go` |
| `D` | `management/server/http/handlers/users/invites_handler.go` |
| `D` | `management/server/http/handlers/users/invites_handler_test.go` |
| `M` | `management/server/http/handlers/users/pat_handler.go` |
| `M` | `management/server/http/handlers/users/pat_handler_test.go` |
| `M` | `management/server/http/handlers/users/users_handler.go` |
| `M` | `management/server/http/handlers/users/users_handler_test.go` |
| `M` | `management/server/http/middleware/auth_middleware.go` |
| `M` | `management/server/http/middleware/auth_middleware_clientip_test.go` |
| `M` | `management/server/http/middleware/auth_middleware_test.go` |
| `D` | `management/server/http/testing/integration/mcp_handler_integration_test.go` |
| `A` | `management/server/http/testing/integration/retired_auth_test.go` |
| `M` | `management/server/http/testing/integration/setupkeys_handler_integration_test.go` |
| `M` | `management/server/http/testing/integration/users_handler_integration_test.go` |
| `D` | `management/server/http/testing/testdata/mcp.sql` |
| `M` | `management/server/http/testing/testing_tools/channel/channel.go` |
| `M` | `management/server/http/testing/testing_tools/channel/routers.go` |
| `M` | `management/server/http/testing/testing_tools/tools.go` |
| `D` | `management/server/identity_provider.go` |
| `D` | `management/server/identity_provider_test.go` |
| `D` | `management/server/idp/dex.go` |
| `D` | `management/server/idp/dex_test.go` |
| `D` | `management/server/idp/embedded.go` |
| `D` | `management/server/idp/embedded_test.go` |
| `M` | `management/server/idp/idp.go` |
| `D` | `management/server/idp/migration/migration.go` |
| `D` | `management/server/idp/migration/migration_test.go` |
| `D` | `management/server/idp/migration/store.go` |
| `M` | `management/server/instance/manager.go` |
| `D` | `management/server/instance/manager_test.go` |
| `D` | `management/server/instance/setup_service.go` |
| `D` | `management/server/instance/setup_service_test.go` |
| `M` | `management/server/integrations/integrated_validator/integrated_validator_mock.go` |
| `M` | `management/server/integrations/integrated_validator/interface.go` |
| `M` | `management/server/integrations/integrated_validator/validator/validator.go` |
| `M` | `management/server/management_proto_test.go` |
| `M` | `management/server/management_test.go` |
| `M` | `management/server/metrics/selfhosted.go` |
| `M` | `management/server/metrics/selfhosted_test.go` |
| `M` | `management/server/migration/migration_test.go` |
| `M` | `management/server/mock_server/account_mock.go` |
| `M` | `management/server/mock_server/management_server_mock.go` |
| `M` | `management/server/peer.go` |
| `M` | `management/server/peer_test.go` |
| `M` | `management/server/permissions/modules/module.go` |
| `M` | `management/server/permissions/roles/network_admin.go` |
| `M` | `management/server/settings/manager.go` |
| `M` | `management/server/setupkey.go` |
| `M` | `management/server/setupkey_test.go` |
| `M` | `management/server/store/sql_store_account.go` |
| `M` | `management/server/store/sql_store_account_test.go` |
| `A` | `management/server/store/sql_store_ephemeral.go` |
| `A` | `management/server/store/sql_store_ephemeral_test.go` |
| `M` | `management/server/store/sql_store_get_account_test.go` |
| `D` | `management/server/store/sql_store_idp_migration.go` |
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
| `D` | `management/server/types/identity_provider.go` |
| `D` | `management/server/types/identity_provider_test.go` |
| `M` | `management/server/types/peer.go` |
| `D` | `management/server/types/proxy.go` |
| `M` | `management/server/types/proxy_access_token.go` |
| `M` | `management/server/types/proxy_access_token_test.go` |
| `M` | `management/server/types/settings.go` |
| `M` | `management/server/types/user.go` |
| `M` | `management/server/user.go` |
| `D` | `management/server/user_invite_test.go` |
| `M` | `management/server/user_test.go` |

## proxy

| Change | Path |
| --- | --- |
| `D` | `proxy/Dockerfile` |
| `D` | `proxy/Dockerfile.multistage` |
| `D` | `proxy/Dockerfile.ubi` |
| `M` | `proxy/README.md` |
| `M` | `proxy/auth/auth.go` |
| `M` | `proxy/internal/accesslog/logger.go` |
| `M` | `proxy/internal/auth/credential_test.go` |
| `M` | `proxy/internal/auth/middleware.go` |
| `M` | `proxy/internal/auth/middleware_test.go` |
| `D` | `proxy/internal/auth/oidc.go` |
| `M` | `proxy/internal/auth/private_deny_test.go` |
| `M` | `proxy/internal/auth/private_status_test.go` |
| `M` | `proxy/internal/auth/session_groups_test.go` |
| `D` | `proxy/internal/auth/tunnel_cache.go` |
| `D` | `proxy/internal/auth/tunnel_cache_test.go` |
| `M` | `proxy/internal/auth/tunnel_lookup_test.go` |
| `M` | `proxy/management_byop_integration_test.go` |
| `M` | `proxy/management_integration_test.go` |
| `M` | `proxy/server.go` |
| `M` | `proxy/web/dist/assets/index.js` |
| `M` | `proxy/web/src/App.tsx` |
| `M` | `proxy/web/src/data.ts` |

## relay

| Change | Path |
| --- | --- |
| `D` | `relay/Dockerfile` |
| `D` | `relay/Dockerfile.ubi` |
| `M` | `relay/cmd/env.go` |
| `M` | `relay/cmd/root.go` |
| `A` | `relay/cmd/secret_file_test.go` |
| `M` | `relay/healthcheck/healthcheck.go` |
| `A` | `relay/healthcheck/readiness_test.go` |
| `A` | `relay/server/listener/ws/forwarded_test.go` |
| `M` | `relay/server/listener/ws/listener.go` |
| `M` | `relay/test/benchmark_test.go` |

## release_files

| Change | Path |
| --- | --- |
| `M` | `release_files/skip-latest.sh` |

## shared

| Change | Path |
| --- | --- |
| `A` | `shared/auth/jwt/epoch.go` |
| `M` | `shared/auth/jwt/extractor.go` |
| `M` | `shared/auth/jwt/extractor_test.go` |
| `A` | `shared/auth/jwt/json.go` |
| `A` | `shared/auth/jwt/profile.go` |
| `A` | `shared/auth/jwt/profile_test.go` |
| `A` | `shared/auth/jwt/publication.go` |
| `A` | `shared/auth/jwt/publication_test.go` |
| `A` | `shared/auth/jwt/transport.go` |
| `M` | `shared/auth/jwt/validator.go` |
| `M` | `shared/auth/jwt/validator_test.go` |
| `M` | `shared/auth/user.go` |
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
| `M` | `shared/management/client/client.go` |
| `M` | `shared/management/client/client_test.go` |
| `M` | `shared/management/client/grpc.go` |
| `M` | `shared/management/client/mock.go` |
| `A` | `shared/management/client/receipt.go` |
| `M` | `shared/management/client/rest/client.go` |
| `M` | `shared/management/client/rest/client_test.go` |
| `D` | `shared/management/client/rest/identity_providers.go` |
| `D` | `shared/management/client/rest/identity_providers_test.go` |
| `M` | `shared/management/client/rest/impersonation.go` |
| `D` | `shared/management/client/rest/instance.go` |
| `D` | `shared/management/client/rest/instance_test.go` |
| `M` | `shared/management/client/rest/options.go` |
| `M` | `shared/management/client/rest/setupkeys.go` |
| `M` | `shared/management/client/rest/setupkeys_test.go` |
| `M` | `shared/management/client/rest/tokens.go` |
| `M` | `shared/management/client/rest/tokens_test.go` |
| `M` | `shared/management/client/rest/users.go` |
| `M` | `shared/management/client/rest/users_test.go` |
| `M` | `shared/management/http/api/openapi.yml` |
| `M` | `shared/management/http/api/types.gen.go` |
| `M` | `shared/management/http/apiv1alpha1/bundle.yaml` |
| `M` | `shared/management/http/apiv1alpha1/openapi.yaml` |
| `M` | `shared/management/http/apiv1alpha1/peer/peer.yaml` |
| `M` | `shared/management/http/apiv1alpha1/peer/peers.yaml` |
| `M` | `shared/management/http/apiv1alpha1/types.gen.go` |
| `M` | `shared/management/http/apiv1alpha1/user/user_components.yaml` |
| `M` | `shared/management/http/apiv1alpha1/user/user_paths.yaml` |
| `M` | `shared/management/proto/management.pb.go` |
| `M` | `shared/management/proto/management.proto` |
| `M` | `shared/management/proto/management_grpc.pb.go` |
| `M` | `shared/management/status/error.go` |

## signal

| Change | Path |
| --- | --- |
| `D` | `signal/Dockerfile` |
| `D` | `signal/Dockerfile.ubi` |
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

## tests

| Change | Path |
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
| `A` | `tests/integration/guest/revision-events.jsonl` |
| `A` | `tests/integration/guest/revision-evidence.md` |
| `A` | `tests/integration/guest/revision.fixture.json` |
| `A` | `tests/integration/guest/revision.md` |
| `A` | `tests/integration/guest/revision_acceptance.py` |
| `A` | `tests/integration/guest/revision_issuer.py` |
| `A` | `tests/integration/guest/revision_migration.py` |
| `A` | `tests/integration/guest/revision_postgresql.py` |
| `A` | `tests/integration/guest/revision_transition.py` |
| `A` | `tests/integration/guest/revision_upgrade.py` |
| `A` | `tests/integration/guest/revisionpeer/main.go` |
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
| `A` | `tests/integration/qemu/stage07-store.example.json` |
| `A` | `tests/integration/qemu/stage07-upgrade.example.json` |
| `A` | `tests/integration/qemu/stage08-compatibility.example.json` |
| `A` | `tests/integration/qemu/stage08-donor-e2e.example.json` |
| `A` | `tests/integration/qemu/stage08-focused.example.json` |
| `A` | `tests/integration/qemu/stage08-ha.example.json` |
| `A` | `tests/integration/qemu/two-node.example.json` |
| `A` | `tests/integration/qemu/ubuntu-remote-postgresql-tls.example.json` |
| `A` | `tests/integration/qemu/ubuntu26-amd64.image.sha256` |

## tools

| Change | Path |
| --- | --- |
| `A` | `tools/identity-cutover/main.go` |
| `D` | `tools/idp-migrate/DEVELOPMENT.md` |
| `D` | `tools/idp-migrate/config.go` |
| `D` | `tools/idp-migrate/main.go` |
| `D` | `tools/idp-migrate/main_test.go` |
| `A` | `tools/principal-migrate/README.md` |
| `A` | `tools/principal-migrate/main.go` |
| `A` | `tools/principal-migrate/review.go` |

## trustedproxy

| Change | Path |
| --- | --- |
| `M` | `trustedproxy/trustedproxy.go` |

## upload-server

| Change | Path |
| --- | --- |
| `D` | `upload-server/Dockerfile` |
| `D` | `upload-server/Dockerfile.release` |
| `M` | `upload-server/server/s3_test.go` |
