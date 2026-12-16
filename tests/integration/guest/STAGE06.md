<!-- STAGE06.md|tests/integration/guest/STAGE06.md|rev 1.0.0 -->

# Native edge qualification in QEMU

> **Historical test record.** These scenarios describe the pre-cutover branch. Local sign-in, enrollment and browser flows have been retired. For current checks, use the [revision fixtures](README.md#current-identity-and-installer-coverage).

Use the locked Debian 13 amd64 cloud image and the fork's [QEMU harness](../README.md). Verify the pinned native inputs and current host-built NetBranch binaries. Build Redis, Traefik and coturn as selected by the topology from the [locked native sources](../../../infrastructure_files/native/sources.lock.json). PostgreSQL and ICU are independent fixture inputs. Host builds use the ordinary Go optimizer, native `-O1`, and at most eight concurrent compile jobs across workstreams.

| QEMU topology | Runtime coverage |
| --- | --- |
| [Paired edge](../qemu/stage06.example.json) | Independent Management and Signal replicas, TLS, encrypted gRPC, WebSocket Relay, OIDC, peers on separate guest networks, and the static Dashboard runtime |
| [Dashboard browser](../qemu/stage06-dashboard.example.json) | Chromium against the native HTTPS edge, OIDC login, account and peer views, CSP, and pinned WASM |
| [Standalone edge](../qemu/stage06-standalone.example.json) | Separate Management, Signal and Relay behind the same HTTPS edge, the Management compatibility port, Signal secondary refusal, local Relay readiness, and OIDC account setup |
| [Native installer](../qemu/stage06-edge-install.example.json) | Protected edge configuration, service identity and readiness, certificate change and guest restart |
| [TURN](../qemu/stage06-turn.example.json) | STUN and authenticated TURN with native coturn and Management-issued credentials |
| [Forwarding trust and diagnostics](../qemu/stage06-trust.example.json) | Explicit trusted proxy hops, direct gRPC peers, malformed configuration, Relay forwarding and startup diagnostics |

The [Dashboard guide](../../../infrastructure_files/native/dashboard/README.md) describes the verified export and browser inputs. The [TURN guide](../../../infrastructure_files/native/TURN.md) records native credential rotation and the separate roles of STUN, TURN and NetBranch Relay.

For the standalone topology, put `netbranch-management`, `netbranch-signal`, `netbranch-relay`, and pinned `traefik` under `bin/`. Compile `./tests/integration/guest/stage06standalone` with `go test -c -tags stage06_standalone` into `bin/stage06-standalone.test`. Place Redis and the PostgreSQL and ICU packages at the paths in a copy of `stage05-stores.example.json` named `stores.json`. Reuse the [Management geographic fixtures](STAGE05.md). Put the renderer at `native/edge.py`, the standalone script and its local imports under `guest/`, and a private `credentials/` tree produced by the paired fixture's `build-inputs` action.

Compile `./combined/cmd` into `bin/stage06-combined.test` for the first action. It verifies that an external Relay owns its dedicated health listener before the second action exercises the standalone application stack.

```sh
python3 tests/integration/qemu/run.py \
  --image /absolute/path/to/debian-13-genericcloud-amd64.qcow2 \
  --image-sha256 003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0 \
  --topology tests/integration/qemu/stage06-standalone.example.json \
  --artifacts /absolute/path/to/guest-inputs \
  --output /absolute/path/to/new-evidence-directory --accel auto
```

The standalone probe reads the Management server key through TLS-verified HTTP/2 and verifies that TCP `33073` refuses connections. It exchanges an encrypted test frame through Signal at the edge, checks that the unconfigured TCP port `10000` refuses connections, and verifies the Relay WebSocket handshake. The paired fixture separately exercises authenticated Relay traffic between real peers. The run manifest records the staged inputs and image hashes, and the guest log names each pass or failure.

## Paired edge and Dashboard

The paired topology runs the shared PostgreSQL and Redis, first Combined Management and Signal replica, Traefik, dedicated Relay/STUN, and Dashboard on the left guest. The right guest runs the second Combined replica. The daemons use separate routed peer subnets on different guest kernels.

| Artifact path in the guest input tree | Content |
| --- | --- |
| `bin/netbranch-server`, `bin/netbranch-relay`, `bin/netbranch` | Current Combined, Relay, and qualified client executables |
| `bin/traefik`, `bin/redis-server` | Traefik 3.8.2 and Redis 8.12.2 built from their [pinned sources](../../../infrastructure_files/native/sources.lock.json) |
| `packages/`, `geo/` | Pinned PostgreSQL, ICU, and geographic fixtures from [Management fixture](STAGE05.md) |
| `native/edge.py` | Current file-provider renderer |
| `dashboard/serve.py`, `dashboard/out/` | Dashboard runtime and verified static export |
| `guest/` | `stage06_edge.py`, `stage06_peer.py`, and their referenced Stage 01 through 05 helpers |
| `edge-lab.json` | Local copy of [the pair fixture plan](stage06_edge.example.json) |
| `stage06-credentials/` | Disposable TLS, peer authentication, and database credentials |

Run `PYTHONDONTWRITEBYTECODE=1 python3 tests/integration/guest/stage06_edge.py build-inputs /absolute/guest-inputs/stage06-credentials`. Use the same harness invocation with `--topology tests/integration/qemu/stage06.example.json`. Allow transient disk space for both guest overlays and the staging transfer.

The fixture starts both replicas before setup and sends a legitimate first-owner request to each. One creates the owner and the other returns HTTP 412. It checks the committed setup state on both replicas and signs in through HTTPS OAuth authorization-code/PKCE as the winning owner. It compares real Management `GetServerKey` replies from both private h2c backends and from HTTPS on the peer networks. It also checks HTTP/2 negotiation, balanced REST requests, and active Management streams on both replicas. It sends direct P2P traffic in both directions, blocks direct reachability, and forces NetBranch Relay. It verifies two authenticated WebSocket peers using the dedicated Relay's active peer metric and stops a replica carrying live streams. Both clients must reconnect with stable addresses and exchange Relay traffic. The second guest sends a native UDP STUN binding request. Run browser checks in the [dedicated topology](../qemu/stage06-dashboard.example.json). The guest verifies the edge journal contains only approved routing and status fields and excludes known fixture credentials.

To replay the replica restart and fresh OAuth checks independently, copy the paired topology and replace its `qualify` action argument with `auth-restart`. The same new ID token must authorize the same owner through HTTPS and both private Management endpoints. The fixture reports numeric HTTP statuses and fixed JWT validation categories. A verifier's explicit before-issuance refusal permits one bounded retry of the same token after both guest clocks reach its issuance time.

For focused owner-setup regressions, compile `./management/server/instance` with `go test -c` into `bin/stage06-management-instance.test`. Add an action on an existing guest with that staged binary and arguments `-test.v -test.timeout=40s '-test.run=^Test(IsSetupRequired|CreateOwnerUser)'`. It checks live setup status, refusal after enrollment, and retry after rollback.

Compile the focused encrypted-RPC identity test on the host using the shared build budget.

```sh
go test -c -p 8 -o /absolute/guest-inputs/bin/stage06-management-transport.test ./management/internals/server
```

Add a QEMU action with command `bin/stage06-management-transport.test -test.v -test.timeout=40s '-test.run=^TestManagementHATransportIdentity$'`. It encrypts a Login request with one replica's advertised key and decrypts it with the other replica's key. It also checks key separation across deployment authority IDs, invalid input, and independent keys in standalone mode without HA.

Traefik 3.8.2 can log a downstream status of zero when WebSocket negotiation writes the 101 response directly to the hijacked connection. The paired test reads the dedicated Relay's `relay_peers` metric with `transport="ws"` during real relayed traffic, before and after the outage. The standalone probe verifies the 101 response on the wire.
