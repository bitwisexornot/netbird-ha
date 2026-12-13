<!-- stage08-coverage.md|docs/ha-parity/stage08-coverage.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# Stage 08 qualification coverage

The release uses the NetBird `v0.85.1` [donor reference](https://github.com/netbirdio/netbird/tree/v0.85.1). The [feature contracts](feature-contracts.md) define the supported boundaries, and the root [alteration inventory](../../ALTERATIONS.md) records fork changes against the original archive. The Stage 08 runs use Debian 13 Trixie amd64 with kernel `6.12.121+deb13-cloud-amd64`, full-system QEMU `10.0.13` in TCG mode, and the pinned image SHA-256 `003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0`. The dependency archive SHA-256 is `ed568d38660a049618189b15b0899c73e16e12a4648a1e4d2e99cb2d7cec5324`. PostgreSQL 17.11 and its Debian ICU dependency are staged separately.

## Fourteen legacy scenarios

Each row specifies the guest observation that maps to the original scenario. The Stage 04 Signal pair uses real encrypted frames between native processes. The Stage 05 Management pair and the Stage 08 soak use real authorized API requests and peer traffic. The focused suites exercise durable fences and worker behavior with narrower setup conditions.

| Legacy scenario | Coverage and evidence boundary |
| --- | --- |
| `TestSignalCrossInstanceMessaging` | Stage 04 Signal pair authenticates two peers and delivers encrypted protobuf messages across replicas. Stage 08 additionally enrolls two native peers and observes both Signal backends through Traefik. |
| `TestSignalRegistryPopulation` | Stage 04 Signal pair observes session-owned presence, the failed node's lease expiry and the surviving node's renewal. Stage 08 observes stream termination at lease expiry during loss of Redis. |
| `TestSignalInstanceFailover` | Stage 04 Signal pair checks stale-owner cleanup and authenticated delivery after recovery. Stage 08 stops the serving standalone Signal process and checks that both sessions reconverge on its survivor. |
| `TestSignalGracefulDegradation` | Stage 04 Signal pair observes local delivery within the confirmed lease, unavailable cross-instance delivery, lease expiry and authenticated delivery after restoration. Stage 08 measures broader peer recovery. |
| `TestSignalRedisChannelIsolation` | Stage 04 Signal pair checks that independently scoped namespaces retain local delivery and isolation, and that a replaced session cannot affect its successor. The Stage 08 focused Signal and distributed cases exercise namespace encoding and envelope validation. |
| `TestSignalTraefikLoadBalancing` | Stage 08 counts actual established connections on both standalone Signal backends with native Traefik and two peer daemons. |
| `TestSignalTraefikFailover` | Stage 08 stops an occupied Signal backend, measures both peer sessions reaching its survivor through the edge and requires bidirectional traffic. |
| `TestManagementUpdatePropagation` | Stage 05 observes an authorized REST write reaching an established encrypted stream on the other replica and real traffic changing. Stage 08 writes on the restarted replica and observes traffic denial and recovery on the two enrolled peers. |
| `TestManagementPeerRegistry` | Stage 05 proves the same peer identity reconnects on a replacement and the former stream closes. The Stage 08 focused PostgreSQL tests exercise owner changes, stale release and ephemeral cleanup fencing against real transactions. |
| `TestManagementDistributedLocks` | Stage 05 support exercises private-domain serialization against native PostgreSQL. Focused Stage 08 runs those transactions and the durable Sync guard. The paired Stage 08 owner bootstrap races valid setup requests against both Dex replicas. The Stage 04 lease fixture separately verifies lease expiry, cancellation and reacquisition with native Redis and SQLite. Simultaneous guarded Management RPCs on two processes during the same lease failure remain unverified by these cases. |
| `TestManagementInstanceFailover` | Stage 08 kills an occupied Management process and measures stream replacement and peer usability. Stage 05 also checks exact peer identity and a new authorized mutation while the former node is stopped. |
| `TestManagementHealthConsistency` | Stage 08 checks refused writes on both Management replicas while PostgreSQL is unavailable, Signal readiness during Redis loss, and private Management and Signal health while the public edge is stopped. The outage exercises single datastore instances. |
| `TestManagementPolicyPropagation` | Stage 05 observes committed policy from the second replica, updates on an established affected stream, and an unaffected peer's isolated map. The Stage 08 focused race suite verifies revision reconciliation, retained slow-peer work and unaffected projection views. The Stage 08 soak observes policy changing both active peers' traffic. |
| `TestManagementFailoverWithSync` | Stage 08 measures replacement of live Management streams through Traefik and observes a new authorized policy change on the replacement streams. Stage 05 confirms preserved peer identity during replacement. |

Historical results record the exact stage commits and the guest evidence in the [Stage 04 Signal PR](https://github.com/bitwisexornot/netbird-ha/pull/5), [Stage 05 Management PR](https://github.com/bitwisexornot/netbird-ha/pull/6), [Stage 06 native edge PR](https://github.com/bitwisexornot/netbird-ha/pull/7), and [Stage 07 upgrade PR](https://github.com/bitwisexornot/netbird-ha/pull/8). Fresh Stage 08 assertions and exact outcomes are listed below.

The earlier integrated Management run observed a third unaffected peer, replacement of an older live stream by the same peer, and single-use enrollment after Redis returned. The Stage 08 focused tests rechecked exact-session fencing, late cleanup, isolated projection views and single-use state. The fresh two-peer soak exercised live policy propagation and dependency faults across the two real client sessions. A compound load test with simultaneous guarded RPCs across multiple processes during shared lease loss remains unverified.

## Qualification lanes

| Lane | Guest entry point and qualification scope | Status |
| --- | --- | --- |
| Native store and focused regression | [Focused suite](../../tests/integration/guest/stage08-focused.example.json) in the [focused topology](../../tests/integration/qemu/stage08-focused.example.json). Thirteen suites recorded 230 passing tests and subtests for native PostgreSQL, Redis and Silo, embedded Dex, Management gRPC, proxy credential lifecycle, MCP grants, network-map queries, Relay, and privileged Linux nftables, DNS and routes. | PASS |
| Focused race | Four race-instrumented suites recorded 41 passing tests and subtests for the ephemeral worker, network-map projection, distributed configuration and Signal. | PASS |
| PostgreSQL-specific tests on SQLite | The private-domain provisioning advisory lock, reconnect serialization and embedded-proxy revision/liveness variants are PostgreSQL-specific. All three native PostgreSQL variants passed. | SKIP · SQLite variants only |
| Legacy single node and SQLite cutover | [Compatibility topology](../../tests/integration/qemu/stage08-compatibility.example.json). Both client generations connected to current Management and Signal. Embedded OIDC code/PKCE and device authorization passed. The cutover from the original fork SQLite data preserved the owner, peer identity, overlay address and WireGuard key. | PASS |
| Mixed-version direct traffic | Fresh Stage 08 replay of the compatibility topology's traffic action passed bidirectional direct traffic from mixed-version daemons and forced Relay with current daemons. The Stage 08 paired soak separately covers current-version direct and forced Relay. | PASS |
| Paired service soak | [Two-guest topology](../../tests/integration/qemu/stage08-ha.example.json) runs independent Management and standalone Signal processes with native Traefik. Both peers exercised direct and forced WebSocket Relay paths, then the fixture injected Management, Signal, Redis, PostgreSQL and edge outages. | PASS |
| Native Signal lease and namespace matrix | A fresh replay of the [two-guest Signal fixture](../../tests/integration/guest/STAGE04.md) verified real cross-instance delivery, per-peer expiry and renewal, isolation, stale cleanup, Redis grace and recovery, and Combined with standalone compatibility. | PASS |
| Deterministic donor and daemon checks | The [ten-action topology](../../tests/integration/qemu/stage08-donor-e2e.example.json) exercised MCP, Agent Network, reverse proxy, remote jobs, nblink and daemon HTTP/JSON. | PASS |

| Candidate evidence | Guest time | Manifest SHA-256 | Action log SHA-256 |
| --- | --- | --- | --- |
| Focused native, privileged and race lanes, 17 suites | 156.995 s | `643568cb0cec2dd6fab1ac53423cd9dae5f66d6d4c2b5a43aba4676d3e201367` | `7fa85e730960828f52821242ac3b1e4bb32263bb2bde499883f89223815412e2` |
| Compatibility smoke, nine named cases | 37.312 s | `755f29d980acc26c1522850f0dea4a082c8c8b34461e2f1b62676d511c7d35e7` | `541e081f60859f9a52cd95c99347b7f6d6a741e109972afccfc88b1212defd72` |
| Persistent SQLite cutover, ten named cases | 23.597 s | `755f29d980acc26c1522850f0dea4a082c8c8b34461e2f1b62676d511c7d35e7` | `9acbec41c13591c2b53d27948693202774ade95b918f63ce39b0d999b102f609` |

The focused artifact snapshot SHA-256 is `c37ed331e48af707573cfa70ae70faca2e923552b1beabbe0803f6388ddb55a5`. The fresh native PostgreSQL store tests, Management gRPC tests and network-map query tests staged alongside their source-relative fixture paths have respective binary digests `4a2398352742e1ab7ce751c228642019cda9d98c37133d775f049c3a7c46bc40`, `6a5472006ebf162e373445d7487904b462fa4e3b892ca77be8a8c6ab13f8b07f` and `14891f0570b211e828b9c656e6409464793cf67c0d333271aa30bf2d763fd1b9`. The manifest records individual digests of the remaining executables under `bin/`.

The SQLite run stages frozen fork `f1cf7f6b9d91ffd17aeb83f81ee61c351cd88442`. The SHA-256 digests of its Combined and client are `89147ae4dabda853e49d349589138917cb05fb15f56d99e22045424cd873eb70` and `8b2576bbcc4faabb4c56535a6668f6bd131c695e55c34c07fa3748f5fda4773f` respectively. The fresh Combined and client digests are `4ada67da0bfa734cbada16f795d68e0742b238f63aea2890cbc041841ba8886c` and `d372ac35241c304e6c5b00855f27d93d4f825d43c47d49dfb746c5392773d2ab`.

## Repeat the focused and compatibility lanes

Use the [native QEMU runner](../../tests/integration/README.md) and the pinned host toolchain. Build with `go test -c -mod=readonly -trimpath -buildvcs=false` under the shared eight-job limit and configure the native compiler for `-O1`. Put each output under the exact guest artifact path in the [focused manifest](../../tests/integration/guest/stage08-focused.example.json). Only the QEMU guest executes those binaries.

| Output basename | Go package | Extra flags |
| --- | --- | --- |
| `stage08-management-grpc.test` | `./management/internals/shared/grpc` | Default |
| `stage08-store.test` | `./management/server/store` | Default |
| `stage08-ha-config.test` | `./management/internals/server/config` | Default |
| `stage08-dex-ha.test` | `./idp/dex` | `-tags=stage07_postgres` |
| `stage08-mcp.test` | `./management/internals/modules/mcpapi` | Default |
| `stage08-peers.test` | `./management/internals/modules/peers` | Default |
| `stage08-cache.test` | `./management/server/cache` | Default |
| `stage08-map-db.test` | `./integration_tests/management/network_map_db` | `-tags=integration` |
| `stage08-s3.test` | `./upload-server/server` | Default |
| `stage08-firewall.test` | `./client/firewall/nftables` | `-tags=privileged` |
| `stage08-dns.test` | `./client/internal/dns` | `-tags=privileged` |
| `stage08-routes.test` | `./client/internal/routemanager` | `-tags=privileged` |
| `stage08-relay.test` | `./relay/server` | Default |
| `stage08-ephemeral-race.test` | `./management/internals/modules/peers/ephemeral/manager` | `-race` |
| `stage08-projection-race.test` | `./management/internals/controllers/network_map/controller` | `-race` |
| `stage08-distributed-race.test` | `./shared/distributed` | `-race` |
| `stage08-signal-race.test` | `./signal/server` | `-race` |

For the focused lane, follow [native datastore staging](../../tests/integration/guest/STAGE02.md) and copy `stage08-focused.example.json` to `suite.json` and `native-stores.example.json` to `stores.json`. Include the pinned PostgreSQL and ICU packages, native Redis and Silo, the four Python helpers listed in the Stage 02 recipe, and `management/server/testdata/*.sql` from the candidate checkout at their original relative locations. Use `stage08-focused.example.json` from the QEMU directory as the topology.

For the compatibility lane, stage the freshly built Combined and Linux client under `bin/` alongside the archived original `netbird-server-legacy` and `netbird-legacy`. Include the two pinned geographic assets, the guest programs `stage01.py`, `stage02.py` and `mesh.py`, and copies of `stage02.example.json` and `stage02-upgrade.example.json` named `stage02.json` and `stage02-upgrade.json`. Use `stage08-compatibility.example.json` as the QEMU topology. Each action uses independent application state within the disposable guest.

## Upgrade and runtime scope

- The maintenance path starts from the original legacy fork and transfers protected configuration and durable state. The Stage 08 compatible rolling rehearsal used Stage 06 and fresh Stage 08 Combined processes in one QEMU guest against shared authorities. The primary continued serving the owner API and transport identity during replica replacement. Continuous two-peer traffic during that rolling rehearsal remains unverified. The paired outage fixture separately observed live traffic after replica loss and reconvergence. [Upgrade procedure](stage07-upgrade.md)
- The Stage 08 restore recreated all three PostgreSQL databases, original binaries and protected profiles. One acknowledged post-checkpoint write and its audit entry were absent. The qualification evidence records the measured maintenance cutover, compatible rolling replacement, authenticated restore and tested checkpoint window. [Current measurements](stage08-evidence.md) · [Stage 07 comparison](https://github.com/bitwisexornot/netbird-ha/pull/8)
- The retained legacy proxy credential was issued using the old Management-wide CLI and authenticated against legacy, upgraded and restored binaries. A separate scoped owner PAT test verified the same user and account. Full proxy or MCP endpoint continuity across replicas and third-party providers require separate fixtures. [Proxy compatibility](stage05-proxy-tokens.md)
- A single PostgreSQL authority and a single Redis service are dependencies of the tested topology. The Redis path covers controlled restart with retained state. The PostgreSQL network-map regression exercises replica-read code using one database pool. PostgreSQL streaming replica failover, lagged read recovery and Redis replication require separate topologies.
