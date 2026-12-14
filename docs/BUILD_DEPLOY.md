<!-- BUILD_DEPLOY.md|docs/BUILD_DEPLOY.md|rev 1.1.0 -->

# Native build and deployment

Build on a Debian or Ubuntu amd64 host with a glibc ABI compatible with the deployment host. Install the operating system's compiler, standard build tools, and CA certificates. Use the Go toolchain declared in [go.mod](../go.mod). Check that the selected toolchain is available before building. The standard qualification suite uses Debian 13 amd64 QEMU. The native installer and Combined service also passed on Ubuntu 26.04.1 LTS with remote PostgreSQL 17.12 TLS on a separate Debian guest. [QEMU tests](TESTING.md) · [Ubuntu installer and remote TLS](ha-parity/ubuntu-remote-postgresql-tls.md)

## Compile release executables

Install suitable build prerequisites with your distribution's package manager. On Debian or Ubuntu they include the following packages.

```sh
sudo apt-get install build-essential ca-certificates curl git pkg-config python3 unzip
go version
```

Use the [GitHub source lock](../infrastructure_files/native/sources.lock.json) and the installer's `fetch` command for the selected native dependencies. Build from those verified downloads in a private build directory. The Go build resolves its modules from `go.mod` and `go.sum`. An optional Dashboard build uses its separate pinned Node and npm workflow. [Source downloads](../infrastructure_files/native/INSTALLER.md#download-pinned-sources) · [Dashboard build](../infrastructure_files/native/dashboard/README.md)

Compile C and C++ code, including CGO, at `-O2` for production. Go uses its standard optimizer. Combined and standalone Management use CGO for embedded Dex SQLite support. Keep a shared limit of eight concurrent build jobs. The following commands produce two typical release payloads.

```sh
mkdir -p /srv/netbird-ha-build/bin
CGO_ENABLED=1 CC=gcc CGO_CFLAGS=-O2 CGO_CXXFLAGS=-O2 \
  go build -mod=readonly -p 8 -trimpath \
    -ldflags '-X github.com/netbirdio/netbird/version.version=0.85.1' \
    -o /srv/netbird-ha-build/bin/netbird-server ./combined
CGO_ENABLED=0 go build -mod=readonly -p 8 -trimpath \
  -ldflags '-X github.com/netbirdio/netbird/version.version=0.85.1' \
  -o /srv/netbird-ha-build/bin/netbird ./client
sha256sum /srv/netbird-ha-build/bin/netbird-server /srv/netbird-ha-build/bin/netbird
```

The other native build targets are `./management`, `./signal`, `./relay`, `./proxy/cmd/proxy`, and `./client/link/cmd/nblink`. Record the checked-out revision, dependency pins, compiler settings, version marker and exact executable hashes. Keep the upstream license and linked dependency notices with any published binary. [Notice collector](../release_files/collect-licenses.sh) · [Upstream license provenance](ha-parity/licenses-v0.85.1.md)

## Build optional native services

Extract verified archives into a private source tree. Build each selected service in the corresponding extracted source directory and keep the build output under the artifacts directory. Redis with TLS and coturn need the system's OpenSSL development headers. For coturn, also install the distribution's libevent and SQLite development packages and the development packages for any additional required coturn features. Install the corresponding runtime libraries on the deployment host.

| Verified source | Build command from the extracted source directory | Payload |
| --- | --- | --- |
| `redis-full-8.12.2.tar.gz` | `make -j8 BUILD_TLS=yes OPTIMIZATION=-O2 MALLOC=libc` | `src/redis-server` → `bin/redis-server` |
| `coturn-4.19.2.zip` | `CFLAGS=-O2 ./configure` followed by `make -j8` | `bin/turnserver` → `bin/turnserver` |
| `traefik-3.8.2.zip` | `CGO_ENABLED=0 go build -p 8 -mod=readonly -buildvcs=false -trimpath -ldflags='-X github.com/traefik/traefik/v3/pkg/version.Version=v3.8.2' -o /srv/netbird-ha-build/bin/traefik ./cmd/traefik` | `bin/traefik` |

Use the Traefik toolchain declared in that tag's `go.mod` for its build. This direct Go build supplies the native file-provider edge using the source tree's embedded assets. The NetBird Dashboard has its own static export. The Go-Redis and Next.js archives record the corresponding upstream source pins. The application builds resolve their verified modules or packages via the Go and npm lock information. [GitHub source lock](../infrastructure_files/native/sources.lock.json) · [Native Dashboard](../infrastructure_files/native/dashboard/README.md)

## Commission the deployment

1. Install and start PostgreSQL 17.11 or later under the database host's own management. Provision the needed NetBird roles and databases. Verify writable connections with the protected PostgreSQL preflight profile. [PostgreSQL prerequisites](ha-parity/stage03-postgresql.md)
2. Prepare the install, service and activation profiles with the expected payload hashes and selected units. Place protected configuration, credentials and durable data outside the immutable release tree. [Native installer](../infrastructure_files/native/INSTALLER.md)
3. Order local dependencies before their consumers. Verify Management's authenticated API and real peer connectivity before restoring that replica to the pool. Confirm both private readiness and public TLS/OIDC checks for deployments served through Traefik. [Management HA](ha-parity/stage05-management-ha.md) · [Signal HA](ha-parity/stage04-signal-configuration.md) · [Traefik edge](ha-parity/stage06-edge.md)
4. Enable the chosen systemd units where appropriate and verify startup after a reboot. Keep each HA replica's application configuration and database authority consistent. A single PostgreSQL or Redis instance remains an availability dependency. [Dashboard](../infrastructure_files/native/dashboard/README.md) · [TURN](../infrastructure_files/native/TURN.md)

Use a maintenance window to migrate between incompatible protocol generations. A compatible replacement can keep one replica in service while a peer reconnects to the replacement. Protect PostgreSQL backups, identity keys and Redis state together. [Upgrade and rollback](ha-parity/stage07-upgrade.md)
