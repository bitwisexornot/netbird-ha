<!-- BUILD_DEPLOY.md|docs/BUILD_DEPLOY.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Native build and deployment

Build NetBird HA v0.85.1 artifacts on a compatible Debian amd64 host. Use the pinned Debian 13 image for full-system QEMU qualification. Deploy the resulting native executables with the fork's systemd profiles. The historical fork remains available as an upgrade and rollback comparison.

## Build on the host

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

The other native executable entry points are `./management`, `./signal`, `./relay`, `./proxy/cmd/proxy`, and `./client/link/cmd/nblink`. Record the actual source revisions, toolchain, version flags, and output hashes. Use a fresh product build for final qualification. The verified compiled dependency archive supplies pinned native dependencies and the frozen legacy comparison binaries. Stage the supplied PostgreSQL and any required system packages separately. [Pinned dependencies](ha-parity/stage03-dependencies.md) · [QEMU integration guide](../tests/integration/README.md)

## Native store test inputs

Stage `native_stores.py`, `stage01.py`, `version_probe.py`, and `run_go_suite.py` together in the guest scripts directory. Use `tests/integration/guest/native-stores.example.json` and a separate Go test manifest to name the checked local inputs and required cases. The launcher verifies the Redis, PostgreSQL and Debian library input hashes and can start the separately staged Silo binary for S3 tests. Only a disposable QEMU guest should run the launcher. PostgreSQL runs unprivileged from the verified package payload, without activating the bundled unit. Keep the separate PostgreSQL package available alongside the reusable compiled-only Redis, coturn, and legacy NetBird archive.

## Prepare and activate native services

1. Stage the reviewed release payload with its exact artifact hashes. Use root-owned service profiles to prepare only the units assigned to this host. Keep protected configuration, keys, and durable data outside the binary generation. [Installer](../infrastructure_files/native/INSTALLER.md)
2. For a new local database, wait for PostgreSQL readiness and provision its database roles before activating a Management process that needs the stores. For a remote data tier, verify the protected connection inputs and writable authority before starting Management. [PostgreSQL provisioning](ha-parity/stage03-postgresql.md) · [Management authority](ha-parity/stage05-management-ha.md)
3. In the runtime profile, list local prerequisites before the services that use them. Check readiness through the private service listeners. Confirm an authenticated application request and live peer connections before returning a backend to the pool. [Signal HA](ha-parity/stage04-signal-configuration.md) · [Native edge](ha-parity/stage06-edge.md)
4. When configuring services to start at boot, preserve dependency order and verify readiness again after a clean restart. A private systemd readiness probe and a public TLS/OIDC path exercise different connections. Verify both where the deployment serves them. [Dashboard](../infrastructure_files/native/dashboard/README.md) · [TURN](../infrastructure_files/native/TURN.md)

Management and Signal use protected HA configuration files. Translate the archived fork's legacy settings to these files before a maintenance cutover. Rehearse database and protected-file recovery on disposable state. A compatible replacement within the current protocol generation can keep a serving replica in the pool. The deployment needs the configured PostgreSQL and Redis services, so a single instance of either remains a data-tier availability dependency. [Upgrade and rollback](ha-parity/stage07-upgrade.md)
