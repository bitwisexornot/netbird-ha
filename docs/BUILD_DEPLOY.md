# Native build and deployment

This is the Stage 01 lab guide. Production installation, dependency activation and failure recovery are qualified in later phases. Build artifacts on a compatible Debian amd64 host and run tests in full-system QEMU guests. Docker and OCI image-based provisioning are disabled in this fork.

## Build baseline artifacts on the host

With the verified Go 1.25.5 toolchain and the dependency cache populated from the locked Go modules, compile the pre-port combined server and Linux client. Keep a shared ceiling of eight build jobs. Use regular Go optimization. The baseline combined server needs CGO for embedded Dex SQLite. Set `CC` to the pinned xPack GCC 15.2.0 compiler and confirm native compile commands use `-O1`. The client can use the pure Go build.

```bash
mkdir -p /absolute/lab-inputs/bin
CGO_ENABLED=1 CC=/absolute/xpack-gcc-15.2.0-1/bin/gcc CGO_CFLAGS=-O1 \
  go build -mod=readonly -p 8 -trimpath -o /absolute/lab-inputs/bin/netbird-server ./combined
CGO_ENABLED=0 go build -mod=readonly -p 8 -trimpath -o /absolute/lab-inputs/bin/netbird ./client
sha256sum /absolute/lab-inputs/bin/netbird-server /absolute/lab-inputs/bin/netbird
```

Use [the QEMU integration guide](../tests/integration/README.md) to stage the exact binaries inside an overlay and run the baseline. The embedded SQLite lab uses isolated state in a disposable guest. A successful SQLite lab run does not establish PostgreSQL, Redis, standby, NAT traversal, or ingress compatibility.

## Native deployment boundaries

Treat existing installations and credentials as migration inputs. Leave existing databases, appliance keys, routes, and running services untouched when using this lab. An explicit migration path and the pinned production installer follow the upstream parity stage. Start PostgreSQL under a dedicated unprivileged account with configuration matching its verified package. For dual control-plane nodes, validate Redis and PostgreSQL behavior independently before declaring availability. Edge routing, standalone and combined service coexistence, dashboard browser flows, and authenticated TURN have distinct gates.
