<!-- STAGE03.md|tests/integration/guest/STAGE03.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# Native installer acceptance in QEMU

Use the fork's [native QEMU harness](../qemu) with its locked Debian 13 amd64 image. Run the two cases in separate disposable guests and retain each redacted guest action log and run manifest.

| Artifact path inside the staged tree | Content |
| --- | --- |
| `native/` | The complete `infrastructure_files/native/` installer directory, source lock and systemd unit templates |
| `guest/` | This guest fixture and its referenced fixture modules |
| `bin/netbird-server` | The current host-built combined binary |
| `bin/netbird`, `bin/netbird-stage02`, `bin/stage03-transport.test` | The current Linux client, verified Stage 02 client, and host-compiled transport tests |
| `bin/redis-server`, `bin/redis-cli`, `bin/turnserver`, `bin/traefik` | The pinned native dependency binaries |
| `packages/grpc-1.86.0.tar.gz`, `packages/postgresql-17-root_17.11-1+root1.0.0_amd64.deb` | The supplied native source archive and binary package |
| `packages/libicu76_76.1-4_amd64.deb` | The pinned Debian runtime companion for the supplied PostgreSQL build |
| `geo/` | The two checked-in geographic test assets listed in [the legacy smoke procedure](README.md#legacy-single-node-smoke) |
| `stage03.json` | A local copy of [the fixture plan](stage03.example.json) |
| `transport.json` | A local copy of [the transport fixture plan](stage03_transport.example.json) |

| Guest action | Coverage |
| --- | --- |
| `sudo -n python3 guest/stage03.py preflight --config stage03.json` | Read-only check and dry run, population of an empty cache from a verified local gRPC archive, offline reuse, native gRPC extraction and verified reuse, repeat staging, failed retrieval in a guest-local namespace without egress, missing payload, checksum mismatch, refused overwrite of an existing release, incompatible executable architecture, and untrusted config ownership. Allow up to 620 seconds. |
| `sudo -n python3 guest/stage03.py lifecycle --config stage03.json` | Occupied-port refusal, clean and repeated activation, real Management, Redis and PostgreSQL service identities, runtime versions, scoped database roles, preserved credentials and rows, rejection of active config changes, automatic rollback from failed readiness, recovery from a failed stop, and interruptions before and after activation commit. Allow up to 600 seconds. |
| `sudo -n python3 guest/stage03_transport.py --config transport.json` | Live combined HTTP/1.1 REST and HTTP/2 gRPC, encrypted Management login, authenticated Signal streams, stream cancellation and connection reuse, two client revisions, and pinned Redis plain and TLS client paths. Allow up to 420 seconds. |
| `sudo -n python3 guest/stage03_postgres_app.py --config stage03.json` | Dedicated installer lane for Management, embedded OIDC and events backed by the separate PostgreSQL databases. Use a fresh guest and allow up to 600 seconds. |

From the checkout on the build host, resolve `stage` to the existing local staging directory. Host commands compile only. Keep the regular Go optimizer and share eight build jobs across the team. For each command use the pinned Go executable and the locally supplied xPack compiler.

```sh
stage=/absolute/path/to/staged-artifacts
go126=/absolute/path/to/go1.26.10/bin/go
gcc=/absolute/path/to/xpack-gcc-15.2.0-1/bin/gcc
gxx=/absolute/path/to/xpack-gcc-15.2.0-1/bin/g++
mkdir -p "$stage/bin"
env GOTOOLCHAIN=local CGO_ENABLED=1 CC="$gcc" CXX="$gxx" CGO_CFLAGS=-O1 CGO_CXXFLAGS=-O1 \
  "$go126" build -mod=readonly -p 8 -o "$stage/bin/netbird-server" ./combined
env GOTOOLCHAIN=local CGO_ENABLED=1 CC="$gcc" CXX="$gxx" CGO_CFLAGS=-O1 CGO_CXXFLAGS=-O1 \
  "$go126" build -mod=readonly -p 8 -o "$stage/bin/netbird" ./client
env GOTOOLCHAIN=local CGO_ENABLED=1 CC="$gcc" CXX="$gxx" CGO_CFLAGS=-O1 CGO_CXXFLAGS=-O1 \
  "$go126" test -mod=readonly -p 8 -tags=stage03_transport -c \
  -o "$stage/bin/stage03-transport.test" ./tests/integration/guest/transport
```

One topology covering all three paths is shown below. Use separate runs and evidence directories when independent results are needed after a failure. The nodes need no inter-guest network. Use free host SSH ports.

```json
{
  "boot_timeout_seconds": 360,
  "nodes": [
    {"name": "installer-preflight", "role": "stage03", "ssh_port": 22550, "memory_mib": 2048},
    {"name": "installer-lifecycle", "role": "stage03", "ssh_port": 22551, "memory_mib": 2048},
    {"name": "installed-transport", "role": "stage03", "ssh_port": 22552, "memory_mib": 2048}
  ],
  "actions": [
    {"node": "installer-preflight", "command": ["sudo", "-n", "python3", "guest/stage03.py", "preflight", "--config", "stage03.json"], "timeout_seconds": 620},
    {"node": "installer-lifecycle", "command": ["sudo", "-n", "python3", "guest/stage03.py", "lifecycle", "--config", "stage03.json"], "timeout_seconds": 600},
    {"node": "installed-transport", "command": ["sudo", "-n", "python3", "guest/stage03_transport.py", "--config", "transport.json"], "timeout_seconds": 420}
  ]
}
```

```sh
python3 tests/integration/qemu/run.py \
  --image /absolute/path/to/debian-13-genericcloud-amd64.qcow2 \
  --image-sha256 003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0 \
  --topology /absolute/path/to/stage03-topology.json --artifacts "$stage" \
  --output /absolute/path/to/new-evidence-directory --accel auto
```

The lifecycle fixture changes native systemd state, installs the staged ICU dependency when absent, and uses a disposable directory under guest `/var/lib`. The normal installer extracts the PostgreSQL payload and the fixture verifies that the bundled root service stays inactive. The fixture induces a candidate readiness failure with a temporary test unit and kills only the installer child after observing its durable activation journal. Recovery verifies that the prior services and their data return. A separate interruption at final journal cleanup checks that a committed release keeps its running services. When one stop fails, the fixture verifies that the other services stop, the release pointer stays in place, and recovery can be retried. Lifecycle Management uses SQLite alongside the independent PostgreSQL and Redis instances. Run the PostgreSQL-backed application action on another disposable overlay with the same staged inputs. Coturn and Traefik routing and multi-node HA are qualified separately.

For a focused post-commit recovery check, use [the single-guest Stage 07 topology](../qemu/stage07-activation.example.json). Stage `infrastructure_files/native/` under `native/` and `stage01.py`, `stage03.py`, `stage03_lifecycle.py`, `stage07_activation.py`, and `version_probe.py` under `guest/`. The fixture uses the guest image's Python executable as a native systemd listener and needs no prebuilt product or database package. It activates two distinct generations through the public installer, interrupts final journal cleanup, and checks that recovery preserves the committed generation and service invocation.

`run.json` records the guest image, artifact digests, per-action exit code and elapsed time. Each `action-*.log` records redacted case results. A failed mandatory case produces a nonzero stage action. Use these records to separate a VM boot or fixture error from a completed installer or transport assertion. Private payload configuration, activation logs, and credentials remain within the disposable guest.
