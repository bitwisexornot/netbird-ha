# Native build and deployment

The parity lab compares the imported NetBird v0.85.1 source with the frozen legacy fork. Build artifacts on a compatible Debian amd64 host. Run all runtime tests in full-system QEMU. Docker and OCI image-based provisioning are disabled in this fork.

## Build the parity binaries on the host

Use verified Go 1.26.10 and the pinned module cache. Keep a shared ceiling of eight concurrent build jobs. Go uses its regular optimizer. Build CGO with xPack GCC 15.2.0 and verify that native compiler commands use `-O1`. Combined and standalone Management need CGO for embedded Dex SQLite. Use the previously built Stage 01 client and combined server only for legacy comparisons.

```bash
mkdir -p /absolute/lab-inputs/bin
CGO_ENABLED=1 CC=/absolute/xpack-gcc-15.2.0-1/bin/gcc CGO_CFLAGS=-O1 \
  go build -mod=readonly -p 8 -trimpath \
    -ldflags '-X github.com/netbirdio/netbird/version.version=0.85.1' \
    -o /absolute/lab-inputs/bin/netbird-server ./combined
CGO_ENABLED=0 go build -mod=readonly -p 8 -trimpath \
  -ldflags '-X github.com/netbirdio/netbird/version.version=0.85.1' \
  -o /absolute/lab-inputs/bin/netbird ./client
sha256sum /absolute/lab-inputs/bin/netbird-server /absolute/lab-inputs/bin/netbird
```

The other native executable entry points are `./management`, `./signal`, `./relay`, `./proxy/cmd/proxy`, and `./client/link/cmd/nblink`. Record the actual source revisions, toolchain, version flags, and output hashes. Follow [the QEMU integration guide](../tests/integration/README.md) and [Stage 02 guest instructions](../tests/integration/guest/STAGE02.md) for the protected SQLite and wire fixtures.

## Native store test inputs

Stage `native_stores.py`, `stage01.py`, `version_probe.py`, and `run_go_suite.py` together in the guest scripts directory. Use `tests/integration/guest/native-stores.example.json` and a separate Go test manifest to name the checked local inputs and required cases. The launcher verifies the Redis, PostgreSQL and Debian library input hashes and can start the separately staged Silo binary for S3 tests. Only a disposable QEMU guest should run the launcher. PostgreSQL runs unprivileged from the verified package payload, without activating the bundled unit. Keep the separate PostgreSQL package available alongside the reusable compiled-only Redis, coturn, and legacy NetBird archive.

## Native deployment boundaries

Use the [native installer guide](../infrastructure_files/native/INSTALLER.md) to verify staged inputs, prepare systemd services and activate or recover a versioned release on Debian 13 amd64. Use the [PostgreSQL guide](ha-parity/stage03-postgresql.md) for the separately staged package, store credentials and migration prerequisites. The [Stage 03 dependency record](ha-parity/stage03-dependencies.md) lists the selected Go modules and the reused native artifacts.

Treat existing deployments and credentials as migration inputs. Leave their databases, appliance keys, routes, and running services untouched when running the lab. The v0.85.1 parity branch rejects legacy HA configuration until the HA overlay is restored. Durable-store migration, edge routing, and multi-node failover have separate phase gates.
