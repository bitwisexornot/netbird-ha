<!-- STAGE04.md|tests/integration/guest/STAGE04.md|rev 1.0.0 -->
# Signal High Availability in QEMU

> **Historical test record.** These scenarios describe the pre-cutover branch. Local sign-in, enrollment and browser flows have been retired. For current checks, use the [revision fixtures](README.md#current-identity-and-installer-coverage).

The [two-guest topology](../qemu/stage04.example.json) runs two Linux kernels and two independent Signal processes on a private QEMU link. Both replicas initially run the standalone binary and serve only their selected Signal port while refusing TCP 10000. The right guest then runs the combined production server against the same Redis and exchanges encrypted peer messages with the remaining standalone replica. The left guest hosts the pinned native Redis instance and the authenticated Go client probe.

The harness forwards only its existing per-guest host SSH ports. The disposable first guest receives a separate SSH key for six fixed Signal lifecycle actions on the right guest. The right guest pins the caller's private source address and disables SSH forwarding and interactive sessions on that key. These controls apply only to the supervised lab fixture.

| Artifact path in the guest input tree | Content |
| --- | --- |
| `bin/netbranch-signal` and `bin/netbranch-server` | Current standalone and combined host-built Linux amd64 executables |
| `bin/stage04-signal.test` | Host-compiled integration probe |
| `bin/redis-server` | Redis 8.12.2 built from its [pinned source](../../../infrastructure_files/native/sources.lock.json) |
| `guest/stage01.py` and `guest/stage04_signal.py` | Guest guard, evidence helpers, and fixture |
| `geo/` | Both pinned geographic fixture files in the [the original guest fixture](stage01.py) |
| `signal-ha-lab.json` | A copy of [the fixture plan](stage04_signal.example.json) |
| `stage04-credentials/` | Fresh fixture secrets from the `build-inputs` step below |

Run the existing host build procedure using the Go toolchain in `go.mod` and the system GCC, host native `-O1`, and a team-wide limit of eight build jobs. Compile the test binary with `go test -c` and execute it through QEMU.

```sh
artifacts=/absolute/path/to/existing/guest-artifacts
go126=/absolute/path/to/go1.26.10/bin/go
gcc=/usr/bin/gcc
mkdir -p "$artifacts/bin" "$artifacts/guest"
env GOTOOLCHAIN=local CGO_ENABLED=1 CC="$gcc" CGO_CFLAGS=-O1 \
  "$go126" build -mod=readonly -p 8 -o "$artifacts/bin/netbranch-signal" ./signal
env GOTOOLCHAIN=local CGO_ENABLED=1 CC="$gcc" CGO_CFLAGS=-O1 \
  "$go126" build -mod=readonly -p 8 -o "$artifacts/bin/netbranch-server" ./combined
env GOTOOLCHAIN=local CGO_ENABLED=1 CC="$gcc" CGO_CFLAGS=-O1 \
  "$go126" test -c -mod=readonly -p 8 -tags=stage04_signal \
  -o "$artifacts/bin/stage04-signal.test" ./tests/integration/guest/signalha
cp tests/integration/guest/stage01.py tests/integration/guest/stage04_signal.py "$artifacts/guest/"
cp tests/integration/guest/stage04_signal.example.json "$artifacts/signal-ha-lab.json"
python3 tests/integration/guest/stage04_signal.py build-inputs "$artifacts/stage04-credentials"
```

```sh
python3 tests/integration/qemu/run.py \
  --image /absolute/path/to/debian-13-genericcloud-amd64.qcow2 \
  --image-sha256 003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0 \
  --topology tests/integration/qemu/stage04.example.json --artifacts "$artifacts" \
  --output /absolute/path/to/new-evidence-directory --accel auto
```

| Case | Assertion |
| --- | --- |
| Independent replicas | Each standalone process serves HA readiness on its selected primary and refuses TCP 10000. |
| Delivery | Real peer authentication and WireGuard-key encrypted protobuf traffic route in both directions across processes. A registration without proof cannot take over an authenticated identity. |
| Invalid envelope | A malformed local Redis fixture reaches the subscriber, produces no peer frame, and is followed by successful signed delivery. |
| Takeover | The old stream terminates and its cleanup leaves the replacement's registration and delivery intact. |
| Namespace isolation | The right guest can communicate with its local stream in a separate namespace while its stream remains unreachable from the left guest. |
| Expiry | A killed node's registration expires while the live node renews its registration. Starting against unavailable Redis fails and leaves its listeners down. |
| Redis outage | Ready status becomes unavailable on both replicas. Existing local traffic continues within the confirmed lease. Cross-instance traffic and new registrations fail closed. Both replicas close expired streams even while Redis remains unavailable. |
| Recovery | Streams with expired registrations close. Peers reconnect and resume cross-instance traffic. |
| Graceful shutdown | The departing replica releases its registration before the lease TTL and terminates its stream. |
| Combined interoperability | The combined replica exchanges valid authenticated frames with the standalone replica in both directions. |

Retain the generated `run.json` and redacted action log. Each completed assertion emits a case result. An incomplete assertion fails the guest action. The private fixture credentials and run-specific SSH files belong only to the disposable test inputs and guest overlays.

## Shared leases and Redis TLS

Build these test executables with the same host toolchain, `-mod=readonly`
and the shared job limit. Use `go test -c` to compile, then run them in the
[one-guest topology](../qemu/stage04-primitives.example.json). Place the pinned
Redis binary, both production executables, `guest/stage01.py`,
`guest/run_go_suite.py` and a copy of [the suite manifest](stage04-primitives.example.json)
as `suite.json`.

| Package | Build tags | Output under `bin/` |
| --- | --- | --- |
| `./tests/integration/guest/ha_lease` | `stage04_ha` | `ha-lease.test` |
| `./shared/distributed` | Default | `distributed.test` |
| `./signal/server` | Default | `signal-server.test` |
| `./signal/peer` | Default | `signal-peer.test` |
| `./signal/cmd` | Default | `signal-command.test` |
| `./combined/cmd` | Default | `combined-command.test` |

The lease fixture starts native Redis with mutual TLS in the guest and uses
temporary SQLite transactions to test fencing, rollback on lease loss, and
reacquisition after a real Redis restart. The standalone case checks TLS trust,
failed startup cleanup, and graceful exit through the production entry point.
The Combined case holds the configured STUN port open to exercise cleanup
after Signal HA has entered startup.
