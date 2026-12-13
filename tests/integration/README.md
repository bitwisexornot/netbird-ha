<!-- README.md|tests/integration/README.md|rev 0.1.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# Native integration and QEMU tests

Run tests in disposable Debian 13 Trixie amd64 full-system guests. Use the [Stage 08 fixtures](guest/STAGE08.md) and [qualification evidence](../../docs/ha-parity/stage08-evidence.md) for the release suite. Build product and test binaries on the host. Keep the aggregate build budget at eight jobs, use `-O1` for C, C++ and CGO compilation, and use standard Go optimization. Use the pinned Go 1.26.10 for current source and xPack GCC 15.2.0-1 for CGO. The original fork comparison uses frozen Go 1.25.5 builds from the dependency archive. Record the actual tool paths, versions, flags and source commit with the evidence.

## Prepare the host and image

Install Python 3.11 or newer, `qemu-system-x86_64`, `qemu-img`, OpenSSH client tools, and one of `cloud-localds`, `genisoimage` or `xorriso`. KVM is preferred when accessible. The runner supports TCG and records which accelerator was used. Host tools may be supplied through local wrappers on `PATH`.

Use the official Debian 13 amd64 cloud-init qcow2 image recorded in the [image checksum lock](qemu/debian13-amd64.image.sha256). The lock records the exact release and Debian's published SHA-512 along with the SHA-256 of the verified bytes. The runner requires the local image and the locked SHA-256. Its base image stays untouched while guests use temporary writable overlays. Guests need cloud-init, OpenSSH, Python 3 and standard Debian utilities. The combined smoke also needs `/dev/net/tun`.

## Stage the basic harness fixtures and host builds

From the repository root, use a clean staging directory that contains only guest inputs and built artifacts.

```sh
mkdir -p stage01-artifacts/guest stage01-artifacts/bin
cp tests/integration/guest/stage01.py stage01-artifacts/guest/
```

For the combined smoke, build the binaries using the exact tool paths installed on the host.

```sh
CGO_ENABLED=1 CC=/path/to/xpack/bin/gcc CXX=/path/to/xpack/bin/g++ \
  CGO_CFLAGS=-O1 CGO_CXXFLAGS=-O1 go build -p 8 -mod=readonly \
  -o stage01-artifacts/bin/netbird-server ./combined
CGO_ENABLED=0 go build -p 8 -mod=readonly -o stage01-artifacts/bin/netbird ./client
cp tests/integration/guest/smoke.example.json stage01-artifacts/smoke.json
mkdir -p stage01-artifacts/geo
cp management/server/testdata/GeoLite2-City_20240305.mmdb \
   management/server/testdata/geonames_20240305.db stage01-artifacts/geo/
```

Host compiler flags in this example apply only to the build. Lab settings and guest service configuration use files. Stage fixture credentials only in a disposable run. Keep persistent logs and shared artifacts free of credentials.

## Run one or two guests

```sh
python3 tests/integration/qemu/run.py \
  --image /path/to/verified/debian-13-genericcloud-amd64.qcow2 \
  --image-sha256 "$(awk '!/^#/ {print $1}' tests/integration/qemu/debian13-amd64.image.sha256)" \
  --topology tests/integration/qemu/self-check.example.json \
  --artifacts stage01-artifacts \
  --output /path/to/new/evidence-directory
```

Choose a fresh output path outside the artifact directory. `--accel tcg` explicitly selects software emulation. The self-check exercises the guest guard, readiness, controlled fixture failure, recovery and cleanup. Use `two-node.example.json` for the same checks on two guests plus private-link connectivity. Set distinct node SSH ports and a distinct peer-link port if the example ports are in use. The runner binds its control and peer-link ports to loopback and disables guest Internet egress. Use the Stage 08 topology for live HA service and client assertions.

For the combined application smoke, use `qemu/smoke.example.json` as the topology and the staged `smoke.json` for product paths and listener ports. This test starts a native loopback instance backed by SQLite and exercises the management API, embedded OIDC, setup-key creation, client enrollment and management/signal sync. See the [guest fixtures](guest/README.md) for the case details.

Topology files contain one or two named nodes and an ordered list of actions. Each action specifies an argv array, one node, and an optional `timeout_seconds`. Actions run from the staged tree and stop at the first failure. The two-node examples use a private, point-to-point subnet. Use the [Stage 08 topology](qemu/stage08-ha.example.json) for the tested placement of independently stoppable application services. Use `--redact-from` with a protected local file containing any additional literal fixture values that need removal from evidence. Prefer emitting purpose-built, sanitized JSON from guest fixtures.

The output directory contains `run.json` with guest image and staged artifact hashes, selected role topology, and per-action results and timings. It also contains redacted guest inventory, serial console, runner logs, and action output. Review evidence before sharing it. A missing required action, exit failure, or boot failure leaves the affected gate open. See the [legacy scenario coverage](../../docs/ha-parity/stage08-coverage.md) for the expected multi-replica observations.
