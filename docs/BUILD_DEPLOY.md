<!-- BUILD_DEPLOY.md|docs/BUILD_DEPLOY.md|rev 3.0.0 -->

# Native build and deployment

Build on a Debian or Ubuntu amd64 host with a glibc ABI compatible with the deployment host. Install the operating system's compiler, standard build tools, and CA certificates. Use the Go toolchain declared in [go.mod](../go.mod). Check that the selected toolchain is available before building. The standard qualification suite uses Debian 13 amd64 QEMU. An earlier installer and Combined service passed on Ubuntu 26.04.1 LTS with remote PostgreSQL 17.12 TLS on a separate Debian guest. The [current qualification](QUALIFICATION-261215-v2.md) is limited to Debian. [QEMU tests](TESTING.md) · [Ubuntu installer and remote TLS](ha-parity/ubuntu-remote-postgresql-tls.md)

## Compile release executables

Install suitable build prerequisites with your distribution's package manager. On Debian or Ubuntu they include the following packages.

```sh
sudo apt-get install build-essential ca-certificates curl git pkg-config python3 unzip
go version
```

Use the [GitHub source lock](../infrastructure_files/native/sources.lock.json) and the installer's `fetch` command for the selected native dependencies. Build from those verified downloads in a private build directory. The Go build resolves its modules from `go.mod` and `go.sum`. An optional Dashboard build uses its separate pinned Node and npm workflow. [Source downloads](../infrastructure_files/native/INSTALLER.md#download-pinned-sources) · [Dashboard build](../infrastructure_files/native/dashboard/README.md)

Compile C and C++ code, including CGO, at `-O2` for production. Go uses its standard optimizer. Build the service binaries and the offline tools from the same source tree. Keep a shared limit of eight concurrent build jobs. The following commands produce two typical release payloads.

```sh
mkdir -p /srv/netbird-ha-build/bin
CGO_ENABLED=1 CC=gcc CGO_CFLAGS=-O2 CGO_CXXFLAGS=-O2 \
  go build -mod=readonly -p 8 -trimpath \
    -ldflags '-X github.com/netbirdio/netbird/version.version=2.0.0' \
    -o /srv/netbird-ha-build/bin/netbird-server ./combined
CGO_ENABLED=0 go build -mod=readonly -p 8 -trimpath \
  -ldflags '-X github.com/netbirdio/netbird/version.version=2.0.0' \
  -o /srv/netbird-ha-build/bin/netbird ./client
# These tools import Management code and live under management/LICENSE.
for tool in principal-migrate identity-cutover authority-upgrade authority-maintain \
            credential-agent credential-gateway; do
  CGO_ENABLED=1 CGO_CFLAGS=-O2 CGO_CXXFLAGS=-O2 go build -mod=readonly -p 8 -trimpath \
    -o "/srv/netbird-ha-build/bin/$tool" "./management/tools/$tool"
done
CGO_ENABLED=0 go build -mod=readonly -p 8 -trimpath -o /srv/netbird-ha-build/bin/mcp-bridge ./management/tools/mcp-bridge
CGO_ENABLED=0 go build -mod=readonly -p 8 -trimpath -o /srv/netbird-ha-build/bin/issuer-sync ./management/tools/issuer-sync
CGO_ENABLED=1 CGO_CFLAGS=-O2 CGO_CXXFLAGS=-O2 go build -mod=readonly -p 8 -trimpath \
  -o /srv/netbird-ha-build/bin/netbird-proxy ./proxy/cmd/proxy
go build -mod=readonly -buildvcs=false -p 8 -trimpath \
  -o /srv/netbird-ha-build/bin/netbird-roster ./proxy/cmd/roster
go build -mod=readonly -buildvcs=false -p 8 -trimpath \
  -o /srv/netbird-ha-build/bin/portalguard ./infrastructure_files/native/dashboard/portalguard
sha256sum /srv/netbird-ha-build/bin/*
```

Review [the optional payload inventory and installation order](../infrastructure_files/native/INSTALLER.md#optional-tools-and-protected-services). Keep the offline tools and the credential agent on their approved hosts. Build the [Dashboard export](../infrastructure_files/native/dashboard/README.md) separately. The operator must commission readers, the three credential families and private HTTP resources independently.

The other native build targets are `./management`, `./signal`, `./relay`, and `./client/link/cmd/nblink`. Record the checked-out revision, dependency pins, compiler settings, version marker and exact executable hashes. Keep the upstream license and linked dependency notices with any published binary. [Notice collector](../release_files/collect-licenses.sh) · [Upstream license provenance](ha-parity/licenses-v0.85.1.md)

## Build optional native services

Extract verified archives into a private source tree. Build each selected service in the corresponding extracted source directory and keep the build output under the artifacts directory. Redis with TLS and coturn need the system's OpenSSL development headers. For coturn, also install the distribution's libevent and SQLite development packages and the development packages for any additional required coturn features. Install the corresponding runtime libraries on the deployment host.

| Verified source | Build command from the extracted source directory | Payload |
| --- | --- | --- |
| `redis-full-8.12.2.tar.gz` | `make -j8 BUILD_TLS=yes OPTIMIZATION=-O2 MALLOC=libc` | `src/redis-server` → `bin/redis-server` |
| `coturn-4.19.2.zip` | `CFLAGS=-O2 ./configure` followed by `make -j8` | `bin/turnserver` → `bin/turnserver` |
| `traefik-3.8.2.zip` | `CGO_ENABLED=0 go build -p 8 -mod=readonly -buildvcs=false -trimpath -ldflags='-X github.com/traefik/traefik/v3/pkg/version.Version=v3.8.2' -o /srv/netbird-ha-build/bin/traefik ./cmd/traefik` | `bin/traefik` |

Use the Traefik toolchain declared in that tag's `go.mod` for its build. This direct Go build supplies the native file-provider edge using the source tree's embedded assets. The NetBird Dashboard has its own static export. The Go-Redis and Next.js archives record the corresponding upstream source pins. The application builds resolve their verified modules or packages via the Go and npm lock information. [GitHub source lock](../infrastructure_files/native/sources.lock.json) · [Native Dashboard](../infrastructure_files/native/dashboard/README.md)

## Commission the deployment

Follow the [identity transition](IDENTITY_CUTOVER.md) for the break with both predecessor protocols. Keep the administrative tools on the protected maintenance host. Register the selected service payloads with the [installer](../infrastructure_files/native/INSTALLER.md). Deploy the [patched Dashboard and TLS gateway](../infrastructure_files/native/dashboard/README.md) from the same revision. Confirm the [qualification limits](QUALIFICATION-261215.md) before enabling traffic.
