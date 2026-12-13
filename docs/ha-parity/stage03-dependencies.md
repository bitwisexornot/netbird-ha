<!-- stage03-dependencies.md|docs/ha-parity/stage03-dependencies.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# Stage 3 Dependency graph

The NetBird module graph upgrades grpc-go to 1.86.0 and go-redis to 9.24.1. The Stage 02 comparison uses the module manifests in commit `0069fbab4239d7e4e7c5b3fe702f3ff1b873b4cd`. The NetBird Go language version remains 1.26.0 and the preferred toolchain remains Go 1.26.10. The verified official Linux amd64 toolchain archive has SHA-256 `ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5`. [Go toolchain downloads](https://go.dev/dl/)

## Direct pins and provenance

| Module | Stage 02 | Stage 03 | Upstream Git commit | License |
| --- | --- | --- | --- | --- |
| `google.golang.org/grpc` | 1.85.0 | 1.86.0 | `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a` | Apache-2.0 |
| `github.com/redis/go-redis/v9` | 9.7.3 | 9.24.1 | `c05142b97cd6a9b06b634149820e8e14837f619d` | BSD-2-Clause |

Both module archives and module manifests match the public Go checksum database. The Go module checksums apply to Go module contents. The submitted go-redis GitHub source ZIP has SHA-256 `e5ff9c4c5461eae0306a1299c9df8f47aa87d330762d2d29fcbc4c03fe9e830b` and identifies the same v9.24.1 Git commit. [grpc-go v1.86.0](https://github.com/grpc/grpc-go/releases/tag/v1.86.0) · [grpc-go checksums](https://sum.golang.org/lookup/google.golang.org/grpc@v1.86.0) · [go-redis v9.24.1](https://github.com/redis/go-redis/releases/tag/v9.24.1) · [go-redis checksums](https://sum.golang.org/lookup/github.com/redis/go-redis/v9@v9.24.1)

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

The Stage 03 phase report records QEMU execution, runtime interoperability and installer acceptance. This inventory records selected Go modules and the verified contents of the native binary cache.
