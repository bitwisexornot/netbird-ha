<!-- STAGE05.md|tests/integration/guest/STAGE05.md|rev 0.1.0 -->
# Management high availability in QEMU

> **Historical test record.** These scenarios describe the pre-cutover branch. Local sign-in, enrollment and browser flows have been retired. For current checks, use the [revision fixtures](README.md#current-identity-and-installer-coverage).

Run the [native harness](../README.md) with the [Management pair topology](../qemu/stage05.example.json) and the locked Debian 13 amd64 image. The guests run independent Combined Management processes. They share the logical OIDC issuer, PostgreSQL authority, separate identity and activity databases, and private Redis with append-only persistence. The right guest uses the left guest's Signal endpoint. The guest driver runs two NetBranch daemons in separate network namespaces and points them at different Management replicas.

| Artifact path in the guest input tree | Content |
| --- | --- |
| `bin/netbranch-server`, `bin/netbranch` | The current Combined server and the qualified Linux client |
| `bin/stage05-management.test` | The integration probe compiled with `go test -c -tags stage05_management` |
| `bin/redis-server` | Redis 8.12.2 built from its [pinned source](../../../infrastructure_files/native/sources.lock.json) |
| `packages/` | PostgreSQL 17.11 and ICU fixture inputs identified by the [guest plan](stage05_management.example.json) |
| `guest/` | `stage05_management.py`, `stage04_signal.py`, `mesh.py`, `stage01.py`, `stage03_lifecycle.py`, `stage03.py`, and `version_probe.py` |
| `geo/` | Both digest-pinned geographic test assets from [the original guest fixture](stage01.py) |
| `management-ha-lab.json` | A local copy of [the fixture plan](stage05_management.example.json) |
| `stage05-credentials/` | Disposable secrets created by `build-inputs` |

On the host, use the Go toolchain in `go.mod` and the system GCC and the native compiler's `-O1` optimization. Share the eight compile jobs across workstreams. The host compiles the binary and test artifacts. The action executes inside QEMU.

```sh
artifacts=/absolute/path/to/guest-artifacts
go126=/absolute/path/to/go1.26.10/bin/go
gcc=/usr/bin/gcc
mkdir -p "$artifacts/bin" "$artifacts/guest"
env GOTOOLCHAIN=local CGO_ENABLED=1 CC="$gcc" CGO_CFLAGS=-O1 \
  "$go126" build -mod=readonly -p 8 -o "$artifacts/bin/netbranch-server" ./combined
env GOTOOLCHAIN=local CGO_ENABLED=1 CC="$gcc" CGO_CFLAGS=-O1 \
  "$go126" test -c -mod=readonly -p 8 -tags stage05_management \
  -o "$artifacts/bin/stage05-management.test" ./tests/integration/guest/managementha
cp tests/integration/guest/{mesh,stage01,stage03,stage03_lifecycle,stage04_signal,stage05_management,version_probe}.py "$artifacts/guest/"
cp tests/integration/guest/stage05_management.example.json "$artifacts/management-ha-lab.json"
PYTHONDONTWRITEBYTECODE=1 python3 tests/integration/guest/stage05_management.py build-inputs "$artifacts/stage05-credentials"
```

```sh
python3 tests/integration/qemu/run.py \
  --image /absolute/path/to/debian-13-genericcloud-amd64.qcow2 \
  --image-sha256 003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0 \
  --topology tests/integration/qemu/stage05.example.json --artifacts "$artifacts" \
  --output /absolute/path/to/new-evidence-directory --accel auto
```

The fixture authorizes temporary intra-guest SSH exclusively for the built-in lifecycle commands on the right guest. The left guest provisions dedicated PostgreSQL roles and stores. PostgreSQL runs under a dedicated local user. The tests bind PostgreSQL and Redis to the private guest network and use mode-0600 files for fixture credentials and database references.

| Case | Assertion |
| --- | --- |
| Startup and auth | A mismatched cluster leaves its listener down. Both valid replicas authenticate the same owner, with separate PostgreSQL databases for Management, identity and activity. |
| Peer policy dataplane | Two normal daemons connected to different Management endpoints pass WireGuard traffic, drop it after an authorized policy write, then pass it again. |
| Committed map propagation | REST updates written on the first replica are visible in PostgreSQL and reach an established encrypted stream on the second. An unrelated peer retains its isolated map. |
| Replica and stream ownership | The same identity and overlay address reconnect to a replacement replica. The former stream terminates within eight seconds. Policy writes reach the established replacement stream while the former node is stopped. |
| Redis outage | A committed policy still reaches the established second-replica stream. Login admission reports retryable unavailability. After Redis restarts from its own data directory, the unconsumed setup key works exactly once across both replicas. |
| PostgreSQL outage | Encrypted login fails during loss of the durable authority. Restart restores the existing peer identity and committed policy and permits fresh map changes. |
| Authentication recovery | A fresh OIDC login after the faults finds the same account owner through the other replica. |

Retain the binary and image digests from the run manifest and sanitized case results from the action log.

## Standalone Management and focused regressions

Run the same QEMU command with the [standalone topology](../qemu/stage05-standalone.example.json). In its guest input tree, put the standalone host build of `./management` at `bin/netbranch-management`. Copy `stage05-stores.example.json` to `stores.json` and place the pinned Redis executable and both Debian packages under `packages/`. Include both geo fixtures and `stage05_standalone.py`, `stage03_transport.py`, `native_stores.py`, `version_probe.py`, `run_go_suite.py`, and `stage01.py` under `guest/`. The guest starts standalone Management with protected configuration, registers a real owner through embedded Dex, shuts Management down cleanly, and verifies the same owner after a fresh login on restart.

For the [focused topology](../qemu/stage05-support.example.json), put `stores.json`, the same files under `packages/`, and `native_stores.py`, `version_probe.py`, `run_go_suite.py`, and `stage01.py` under `guest/`. Copy `stage05-support.example.json` to `suite.json`. Build the following host test executables with the same compiler and `go test -c -p 8 -mod=readonly`. The topology passes the endpoint file to the tests inside QEMU. Check named subtests and skips in the guest output.

| Guest binary path | Go package |
| --- | --- |
| `management/internals/shared/grpc/stage05-management-grpc.test` | `./management/internals/shared/grpc` |
| `bin/stage05-ha-config.test` | `./management/internals/server/config` |
| `management/server/store/stage05-store.test` | `./management/server/store` |
| `bin/stage05-ephemeral.test` | `./management/internals/modules/peers/ephemeral/manager` |
| `bin/stage05-peers.test` | `./management/internals/modules/peers` |
| `bin/stage05-projection.test` | `./management/internals/controllers/network_map/controller` |
| `bin/stage05-mcp.test` | `./management/internals/modules/mcpapi` |

Copy `management/server/testdata/auth_callback.sql` and `management/server/testdata/extended-store.sql` from the checkout to the same paths in the guest input tree. The guest runs each executable from its parent directory. The two executables that read SQL fixtures use their package directories so their relative fixture paths resolve.

The focused guest checks Management's credential renewal timing and shutdown, concurrent shared Redis auth claims and MCP refresh, proxy-token validity, PostgreSQL session and cleanup fencing, and committed-map reconciliation. Separate [TURN and Relay](STAGE06.md) and [upgrade and restore](STAGE07.md) fixtures cover those deployments.
