<!-- stage08-dependencies.md|docs/ha-parity/stage08-dependencies.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Stage 08 dependency and notice inventory

This inventory identifies the native Linux amd64 NetBird build inputs and the external packages used in qualification. The original NetBird v0.85.1 source license files, component notices, AUTHORS, contributor agreement, REUSE mapping, Inter OFL, notice collectors, and frontend lock files remain byte-for-byte and mode-for-mode equal to the donor tree. The tracked fork delta and original archive digest are in [ALTERATIONS.md](../../ALTERATIONS.md). See the [donor notice audit](licenses-v0.85.1.md) for the exact preserved paths and [Stage 03 dependencies](stage03-dependencies.md) for the changes to the module build list.

## Linked Linux amd64 Go modules

The checked [linked-module inventory](stage08-runtime-dependencies.tsv) comes from static `go version -m` records for these exact artifacts. It contains 248 distinct effective module versions and 292 matching root notice files in the pinned offline Go module cache. Each row has the effective module path, version and checksum, the linked binary names, any replaced module coordinates, and notice basenames with their SHA-256 digests. The client CIRCL replacement is recorded under its Codeberg source path. Use that effective source when locating its notices.

| Artifact | Command package relative to repository root | Go toolchain | CGO | Linked module records | SHA-256 |
| --- | --- | --- | ---: | ---: | --- |
| `netbird` | `client` | `go1.26.10` | 1 | 119 | `d372ac35241c304e6c5b00855f27d93d4f825d43c47d49dfb746c5392773d2ab` |
| `netbird-server` | `combined` | `go1.26.10` | 1 | 197 | `4ada67da0bfa734cbada16f795d68e0742b238f63aea2890cbc041841ba8886c` |
| `netbird-management` | `management` | `go1.26.10` | 1 | 188 | `031b027713184e0ae57d5a1d595f68054516abbd317ca131923657cb39fad30b` |
| `netbird-signal` | `signal` | `go1.26.10` | 1 | 71 | `270c93dab67dbd10081e5c12e4383b46626dd747031686691e42950177c7d2c6` |
| `netbird-relay` | `relay` | `go1.26.10` | 1 | 73 | `b0dc173b355352dcd134a22e321ce8af276e824bc88786f101254b3358aa2808` |

The linked-module inventory tracks the five listed binaries. Their dynamic ELF entries name `libc.so.6` and `libresolv.so.2`, which come from the guest's C library package. Optional Proxy, upload service, UI and non-Linux builds require a notice collection for their own build inputs. The module-root list records available files and provenance. Package-specific and embedded asset terms may also apply to a distribution. The selected Go toolchain also carries `LICENSE` SHA-256 `911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad` and `PATENTS` SHA-256 `96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc`.

Use the preserved [native notice collector](../../release_files/collect-licenses.sh) with the same command package, CGO setting, tags, architecture and module cache as the binary. Supply the component license for a server. Run the following command from the repository root with the selected Go toolchain and inputs staged.

```sh
CGO_ENABLED=1 GOOS=linux release_files/collect-licenses.sh \
  -l combined/LICENSE /srv/staging/combined-licenses ./combined amd64
```

The collector assembles exact root notice texts for the current command. Keep the original donor notices and relevant included asset terms with the selected output. If Proxy's web assets are part of a distribution, the collector's `-w` option also uses the pinned npm dependency metadata and installed Proxy notices. [Proxy web notice collector](../../proxy/web/scripts/third-party-licenses.mjs)

## External native and browser components

The reusable binary archive `netbird-ha-dependencies-debian13-amd64.tar.xz` retains SHA-256 `ed568d38660a049618189b15b0899c73e16e12a4648a1e4d2e99cb2d7cec5324`. It supplies test and deployment prerequisites independently of the current NetBird source tree. Preserve the archive and its internal manifests as a pinned engineering input. [Native source locks](../../infrastructure_files/native/sources.lock.json)

| Input | Role and notice boundary |
| --- | --- |
| Redis 8.12.2 | Cached core built with TLS, system OpenSSL and bundled allocator. The cache has the Redis license options and available bundled project notices. The pinned Redis source archive retains `redis-8.12.2/deps/lua/COPYRIGHT` and the notice headers of `deps/linenoise/linenoise.c` and `linenoise.h`. The cache's license directory omits these terms. |
| coturn 4.19.2 | Cached native TURN server and utilities. The project BSD 3-Clause notice is present. The recorded build uses guest OpenSSL, libevent, libmicrohttpd, SQLite, and C runtime libraries. These packages preserve their own distribution metadata and notices. |
| Traefik 3.8.2 | Official static Linux amd64 artifact. The cache includes the project MIT notice and executable checksum. Its cache notice directory contains only the project notice. The Go linked-module manifest of that official binary is a separate distribution input from the current NetBird's module graph. |
| Frozen NetBird baseline | Legacy fork client and Combined server from `f1cf7f6b9d91ffd17aeb83f81ee61c351cd88442`. The cache contains their first-party BSD and AGPL notices. Their recorded Go 1.25.5 build information marks the checkout modified. Use the frozen executable checksums for baseline enrollment and recovery comparisons, and consult their separate linked-module closure when collecting notices. |
| PostgreSQL 17.11 amd64 and Debian ICU | Supplied `postgresql-17-root_17.11-1+root1.0.0_amd64.deb`, SHA-256 `50f0d04cad968f16506be802a4d0f958b002bcfb14b997e1b596eccee900c408`. It declares `libicu76` and carries `/usr/share/doc/postgresql-17-root/copyright`. PostgreSQL and ICU are staged from separate native packages. |
| Dashboard and WebAssembly assets | Dashboard `v2.101.0` with Next.js `16.5.1`, Node `24.24.0` and npm `11.21.3`. The Stage 06 static export carries the Dashboard, locked npm, font, Go and NetBird WebAssembly, and IronRDP MIT and Apache notices. Its lockfile SHA-256 is `2a4ac3d85d332c3189ad9a2ca2cac413a636426db35b2876e0f9392e121c2fae`. The generated third-party notice file SHA-256 is `2f84260a5a66d4466468146fdb5a189b645fbd354b7d12c6e67fa1d1946ae704`. |
| Chromium QEMU fixture | Headless shell and ChromeDriver `159.0.8154.59` with a signed Debian package lock for the guest runtime. It carries its Chromium and driver texts, third-party driver notices and Debian component notices. Only the browser test lane stages it. |
| NGINX QEMU fixture | Debian `nginx_1.26.3-3+deb13u10_amd64.deb`, SHA-256 `222f1f296cb91a67323fdca0e37c4f34a7be78d14de043f15b2f76acdd8750a9`. Donor E2E stages its native executable with SHA-256 `3f804ae7dda33a8368993d5d6087bfbc5fbf8c8ed1760af12fc9e8a74966d8a7`. The package's `/usr/share/doc/nginx/copyright` records the BSD-2-Clause, Expat, GPL-2+ and public-domain file groups. Its SHA-256 is `a6515aa814d33c9ee82713c3ba7b02aa84dafa92460d74102546e0d204bf8bd1`. |
| Silo QEMU fixture | Native S3-compatible test service `RELEASE.2026-09-16T00-00-00Z` from `silo_20260916000000.0.0_linux_amd64.tar.gz`, SHA-256 `381e745510a8fb64323d7bb3207f95984b7f4ed826f4fcad318f97683c420c73`. The guest loader verifies executable SHA-256 `a601d12c92f67e1f283e4b5da9a341c6dae965b6c013fb6abe2274f13950a113`. The release archive carries an AGPLv3 `LICENSE` and a `NOTICE` attributing MinIO and Silo changes. |
| Build-only native gRPC and compiler tools | The provided gRPC C/C++ source `v1.86.0` is a separate pinned native input. NetBird's Go service uses the linked grpc-go module. Native build and ABI tools have their own pinned source or distribution artifacts. |

The NGINX and Silo fixtures stage digest-checked executables for guest tests. Their package and release notices identify the inputs and remain separate from the five NetBird binaries' inventory. [Donor E2E reproduction](../../tests/integration/guest/STAGE08.md#native-donor-end-to-end-checks) · [Native store staging](../../tests/integration/guest/STAGE02.md)

For the Dashboard runtime and browser fixture procedures, see [native Dashboard](../../infrastructure_files/native/dashboard/README.md). For the pre-existing external cache gaps, see [Stage 03 cache provenance](stage03-dependencies.md). The source-tree notice verification and the Linux Go module inventory are complete within their listed scopes. A separately assembled redistribution of cached external binaries must account for the outstanding component and linked-module notices described above.
