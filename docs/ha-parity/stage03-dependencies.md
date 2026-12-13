<!-- stage03-dependencies.md|docs/ha-parity/stage03-dependencies.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# Stage 03 dependency graph and native build cache

The NetBird module graph upgrades grpc-go to 1.86.0 and go-redis to 9.24.1. The Stage 02 comparison uses the module manifests in commit `0069fbab4239d7e4e7c5b3fe702f3ff1b873b4cd`. The NetBird Go language version remains 1.26.0 and the preferred toolchain remains Go 1.26.10. The verified official Linux amd64 toolchain archive has SHA-256 `ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5`. [Go toolchain downloads](https://go.dev/dl/)

## Direct pins and provenance

| Module | Stage 02 | Stage 03 | Upstream Git commit | License |
| --- | --- | --- | --- | --- |
| `google.golang.org/grpc` | 1.85.0 | 1.86.0 | `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a` | Apache-2.0 |
| `github.com/redis/go-redis/v9` | 9.7.3 | 9.24.1 | `c05142b97cd6a9b06b634149820e8e14837f619d` | BSD-2-Clause |

Both module archives and module manifests match the public Go checksum database. The Go module checksums apply to Go module contents. The submitted go-redis GitHub source ZIP has SHA-256 `e5ff9c4c5461eae0306a1299c9df8f47aa87d330762d2d29fcbc4c03fe9e830b` and identifies the same v9.24.1 Git commit. [grpc-go v1.86.0](https://github.com/grpc/grpc-go/releases/tag/v1.86.0) · [grpc-go checksums](https://sum.golang.org/lookup/google.golang.org/grpc@v1.86.0) · [go-redis v9.24.1](https://github.com/redis/go-redis/releases/tag/v9.24.1) · [go-redis checksums](https://sum.golang.org/lookup/github.com/redis/go-redis/v9@v9.24.1)

The local native gRPC archive `grpc-1.86.0.tar.gz` identifies upstream C/C++ commit `a7de7690dfd1a3d94cf77d36399b18f35cf94052` and has SHA-256 `03d350c8823a82a01612032a564a98d98bf20755d66dbc23107a853c5517cf32`. It is a separate Apache-2.0 source input for native tooling. The Go module supplies the NetBird services' gRPC code. [Native gRPC v1.86.0](https://github.com/grpc/grpc/releases/tag/v1.86.0)

## Selected production modules

The Linux amd64 package graph uses CGO and the default build tags for the command packages `./client`, `./combined`, `./management`, `./signal`, `./relay`, `./proxy` and `./upload-server`. The command package closure moves from 274 to 275 external modules. The inventory excludes the Go standard library and the main NetBird module.

| Runtime dependency | Stage 02 | Stage 03 |
| --- | --- | --- |
| `google.golang.org/grpc` | 1.85.0 | 1.86.0 |
| `github.com/redis/go-redis/v9` | 9.7.3 | 9.24.1 |
| `cloud.google.com/go/compute/metadata` | 0.9.0 | 0.10.0 |
| `github.com/go-jose/go-jose/v4` | 4.1.4 | 4.1.5 |
| `github.com/klauspost/cpuid/v2` | 2.3.0 | 2.4.0 |
| `go.opentelemetry.io/otel` and its `metric`, `sdk`, `sdk/metric` and `trace` modules | 1.45.0 | 1.47.0 |
| `go.opentelemetry.io/otel/log` | Absent from the package closure | 1.47.0 |
| `go.uber.org/atomic` | Absent from the package closure | 1.12.0 |
| `golang.org/x/oauth2` | 0.36.0 | 0.37.0 |
| `golang.org/x/sys` | 0.48.0 | 0.50.0 |
| `google.golang.org/genproto/googleapis/api` and `rpc` | `v0.0.0-20260817212433-ac3dfec99bb1` | `v0.0.0-20260921155816-b14227669459` |
| `github.com/dgryski/go-rendezvous` | `v0.0.0-20200823014737-9f7001d12a5f` | Absent from the package closure |

The wider Go module build list moves from 727 to 729 external modules. It still lists rendezvous transitively and additionally changes the GCP operations detector from 1.35.0 to 1.38.0, the Envoy module from `v1.39.1-0.20260819172001-e6e3fd93e4be` to `v1.40.1-0.20261014170222-9c4befd3c419`, go-spiffe from 2.8.1 to 2.8.2, the OTel GCP detector from 1.45.0 to 1.46.0 and the OTel `metric/x` module from 0.67.0 to 0.69.0.

OpenTelemetry 1.47.0 imports its separately versioned logging package. The updated graph includes that package and its module checksums. Module tidying removes unused prior sums and records current xxh3 checksums for the wider graph. The package closure resolves with `GOPROXY=off` from the seeded cache. `go mod tidy -diff` is clean and `go mod verify` reports all modules verified.

## License preservation and changed modules

Stage 03 preserves the tracked NetBird license texts, AUTHORS, contributor agreement, REUSE mapping, Inter OFL, notice collectors, and license workflow from the Stage 02 tree byte-for-byte. [Stage 02 license and asset provenance](licenses-v0.85.1.md)

The inventory below covers every module added or upgraded in the new build list. The root license and notice files of all 19 upgraded modules match their Stage 02 versions byte-for-byte. The two newly selected modules carry Apache-2.0 and MIT terms, respectively. The versions are in the direct pin and dependency-delta sections.

| Changed Go modules | License | Files in the module root |
| --- | --- | --- |
| `google.golang.org/grpc` | Apache-2.0 | `LICENSE`, `NOTICE.txt` |
| `github.com/redis/go-redis/v9` | BSD-2-Clause | `LICENSE` |
| `cloud.google.com/go/compute/metadata`, `github.com/go-jose/go-jose/v4`, `google.golang.org/genproto/googleapis/api`, `google.golang.org/genproto/googleapis/rpc` | Apache-2.0 | `LICENSE` |
| `go.opentelemetry.io/otel` and its `log`, `metric`, `metric/x`, `sdk`, `sdk/metric` and `trace` modules | Apache-2.0 | `LICENSE` in each module |
| `github.com/GoogleCloudPlatform/opentelemetry-operations-go/detectors/gcp`, `github.com/envoyproxy/go-control-plane/envoy`, `github.com/spiffe/go-spiffe/v2`, `go.opentelemetry.io/contrib/detectors/gcp` | Apache-2.0 | `LICENSE` |
| `github.com/klauspost/cpuid/v2`, `go.uber.org/atomic` | MIT | `LICENSE` and `LICENSE.txt`, respectively |
| `golang.org/x/oauth2`, `golang.org/x/sys` | BSD-3-Clause | `LICENSE` in each module, plus `PATENTS` in `x/sys` |

The new checksums for `github.com/zeebo/xxh3` cover the already-selected v1.1.0, whose root `LICENSE` is BSD-2-Clause. The release collector reads the terms of the Go standard library, used packages, replacement modules and proxy web assets from the selected build inputs. [Release notice collector](../../release_files/collect-licenses.sh)

## Native build cache

The reusable Stage 01 archive `netbird-ha-dependencies-debian13-amd64.tar.xz` has SHA-256 `ed568d38660a049618189b15b0899c73e16e12a4648a1e4d2e99cb2d7cec5324`. Use the cached native executables together with freshly built Stage 03 NetBird binaries. The cache includes source and build provenance, license notices, the executable checksums, and the cached Redis and coturn static libraries.

| Reusable executable | Version | SHA-256 | Build and runtime profile |
| --- | --- | --- | --- |
| `redis/bin/redis-server` | 8.12.2 | `468ade8985c8d76b07759d9ca00f0224cef6b9caa3cfadfe0bdfbe15f70ede25` | Redis core built with TLS and the bundled allocator using xPack GCC 15.2.0-1, effective `-O1`, and two parallel host jobs. Uses system OpenSSL and glibc. |
| `redis/bin/redis-cli` | 8.12.2 | `5d397e1981adcbf0f245f2580d34c76a04c8e975d543977c82fc8200edaa355f` | Companion TLS-capable CLI from the same Redis build. |
| `coturn/bin/turnserver` | 4.19.2 | `eae88c04ade43194b819b6234efbad084bef947c5d400740c549bc3943e06e76` | xPack GCC 15.2.0-1, CMake 4.4.5 and Ninja 1.12.1 at effective `-O1` with two parallel host jobs. OpenSSL, libevent, Prometheus and SQLite are enabled. Debian runtime dependencies include libevent, libmicrohttpd and SQLite. |
| `traefik/bin/traefik` | 3.8.2 | `aab2e9145e7693e6d097d2bd4ef4e3606292e7c569b2774e7a62f812ed53a5c8` | Official static Linux amd64 release binary. The upstream release asset has SHA-256 `f2e544f0d445b084085cedde63385810ad28713edecbc6f37969bceb7f407b34`. |

The cached Redis build selects the core of the verified Redis 8.12.2 full source, SHA-256 `29541480b7c953f555e18f0405fa3444a4df60e0140fcbfb7064d151b528d29a`. Redis bundles additional modules that use a separate toolchain and a CMake range capped at 3.31.6. Coturn uses the supplied CMake 4.4.5. Redis 8 provides RSALv2, SSPLv1 and AGPLv3 licensing options. Coturn and Traefik ship BSD-3-Clause and MIT license notices, respectively. [Redis release archive](https://github.com/redis/redis/releases/tag/8.12.2) · [coturn source](https://github.com/coturn/coturn/releases/tag/4.19.2) · [Traefik release](https://github.com/traefik/traefik/releases/tag/v3.8.2)

The immutable cache includes the Redis license and bundled notices for CRoaring, fpconv, HdrHistogram, hiredis, jemalloc, TRE and xxHash. The Lua MIT text and linenoise BSD-2-Clause copyright and conditions are retained in the pinned Redis source under `deps/lua/COPYRIGHT` and the headers of `deps/linenoise/linenoise.c` and `linenoise.h`. Those texts need to accompany a distribution that uses the cached Lua and Redis binaries. The cache contains the coturn project license, official Traefik release license, and the legacy NetBird BSD and AGPL notices. Complete linked Go notice sets for the upstream Traefik and legacy NetBird binaries are outside the cache inventory. Keep the cache as the engineering reuse input and assemble the release notice set from the exact distribution payloads.

PostgreSQL 17.11 comes from the separately supplied local amd64 package, SHA-256 `50f0d04cad968f16506be802a4d0f958b002bcfb14b997e1b596eccee900c408`. The package depends on the Debian 13 `libicu76` ABI and carries a root-service unit. The native NetBird HA deployment uses an unprivileged PostgreSQL service. [Debian libicu76](https://packages.debian.org/trixie/libicu76)

The Stage 03 phase report records QEMU execution, runtime interoperability and installer acceptance. This inventory records selected Go modules and the verified contents of the native binary cache.
