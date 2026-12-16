<!-- stage08-dependencies.md|docs/ha-parity/stage08-dependencies.md|rev 1.0.0 -->

# Stage 08 dependency and notice inventory

This inventory identifies the native Linux amd64 NetBranch build inputs and the external packages used in qualification. The original NetBranch v0.85.1 source license files, component notices, AUTHORS, contributor agreement, REUSE mapping, Inter OFL, notice collectors, and frontend lock files remain byte-for-byte and mode-for-mode equal to the donor tree. The tracked fork delta and original archive digest are in [ALTERATIONS.md](../../ALTERATIONS.md). See the [donor notice audit](licenses-v0.85.1.md) for the exact preserved paths and [Stage 03 dependencies](stage03-dependencies.md) for the changes to the module build list.

## Linked Linux amd64 Go modules

The checked [linked-module inventory](stage08-runtime-dependencies.tsv) comes from static `go version -m` records for these exact artifacts. It contains 248 distinct effective module versions and 292 matching root notice files in the resolved Go module sources. Each row has the effective module path, version and checksum, the linked binary names, any replaced module coordinates, and notice basenames with their SHA-256 digests. The client CIRCL replacement is recorded under its Codeberg source path. Use that effective source when locating its notices.

| Artifact | Command package relative to repository root | Go toolchain | CGO | Linked module records | SHA-256 |
| --- | --- | --- | ---: | ---: | --- |
| `netbranch` | `client` | `go1.26.10` | 1 | 119 | `d372ac35241c304e6c5b00855f27d93d4f825d43c47d49dfb746c5392773d2ab` |
| `netbranch-server` | `combined` | `go1.26.10` | 1 | 197 | `4ada67da0bfa734cbada16f795d68e0742b238f63aea2890cbc041841ba8886c` |
| `netbranch-management` | `management` | `go1.26.10` | 1 | 188 | `031b027713184e0ae57d5a1d595f68054516abbd317ca131923657cb39fad30b` |
| `netbranch-signal` | `signal` | `go1.26.10` | 1 | 71 | `270c93dab67dbd10081e5c12e4383b46626dd747031686691e42950177c7d2c6` |
| `netbranch-relay` | `relay` | `go1.26.10` | 1 | 73 | `b0dc173b355352dcd134a22e321ce8af276e824bc88786f101254b3358aa2808` |

The linked-module inventory tracks the five listed binaries. Their dynamic ELF entries name `libc.so.6` and `libresolv.so.2`, which come from the guest's C library package. Optional Proxy, upload service, UI and non-Linux builds require a notice collection for their own build inputs. The module-root list records available files and provenance. Package-specific and embedded asset terms may also apply to a distribution. The selected Go toolchain also carries `LICENSE` SHA-256 `911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad` and `PATENTS` SHA-256 `96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc`.

Use the preserved [native notice collector](../../release_files/collect-licenses.sh) with the same command package, CGO setting, tags, architecture and module versions as the binary. Supply the component license for a server. Run the following command from the repository root with the selected Go toolchain and verified inputs.

```sh
CGO_ENABLED=1 GOOS=linux release_files/collect-licenses.sh \
  -l combined/LICENSE /srv/netbranch/combined-licenses ./combined amd64
```

The collector assembles exact root notice texts for the current command. Keep the original donor notices and relevant included asset terms with the selected output. If Proxy's web assets are part of a distribution, the collector's `-w` option also uses the pinned npm dependency metadata and installed Proxy notices. [Proxy web notice collector](../../proxy/web/scripts/third-party-licenses.mjs)

## External native and browser components

Get the pinned deployment sources directly from GitHub with the [native source lock](../../infrastructure_files/native/sources.lock.json). Follow the [current build and deployment guide](../BUILD_DEPLOY.md) for release inputs and toolchain requirements.

| Input | Role and notice boundary |
| --- | --- |
| Redis 8.12.2 | Build the native Redis core from its verified GitHub release source. Preserve the Redis license options and notice headers for bundled code, including Lua and linenoise. |
| coturn 4.19.2 | Build coturn from its verified GitHub tag. Preserve the project BSD 3-Clause notice and the distribution notices for the linked native libraries. |
| Traefik 3.8.2 | Build Traefik from its verified GitHub tag. Preserve the project MIT notice and collect the notices for its own linked Go modules. |
| Frozen NetBranch baseline | Legacy fork client and Combined revisions are historical controls in the QEMU evidence. The runtime production build uses the pinned fork checkout and its linked-module notice inventory. |
| PostgreSQL 17.11 amd64 and Debian ICU | The installation prerequisite is an independently installed PostgreSQL server at version 17.11 or newer. The QEMU package and ICU were guest-only inputs. Retain the notices provided by the chosen distribution. [Database configuration](stage03-postgresql.md) |
| Dashboard and WebAssembly assets | Dashboard `v2.101.0` with Next.js `16.5.1`, Node `24.24.0` and npm `11.21.3`. The Stage 06 static export carries the Dashboard, locked npm, font, Go and NetBranch WebAssembly, and IronRDP MIT and Apache notices. Its lockfile SHA-256 is `2a4ac3d85d332c3189ad9a2ca2cac413a636426db35b2876e0f9392e121c2fae`. The generated third-party notice file SHA-256 is `2f84260a5a66d4466468146fdb5a189b645fbd354b7d12c6e67fa1d1946ae704`. |
| Chromium QEMU fixture | Headless shell and ChromeDriver `159.0.8154.59` with a signed Debian package lock for the guest runtime. It carries its Chromium and driver texts, third-party driver notices and Debian component notices. Only the browser test lane stages it. |
| NGINX QEMU fixture | Debian `nginx_1.26.3-3+deb13u10_amd64.deb`, SHA-256 `222f1f296cb91a67323fdca0e37c4f34a7be78d14de043f15b2f76acdd8750a9`. Donor E2E stages its native executable with SHA-256 `3f804ae7dda33a8368993d5d6087bfbc5fbf8c8ed1760af12fc9e8a74966d8a7`. The package's `/usr/share/doc/nginx/copyright` records the BSD-2-Clause, Expat, GPL-2+ and public-domain file groups. Its SHA-256 is `a6515aa814d33c9ee82713c3ba7b02aa84dafa92460d74102546e0d204bf8bd1`. |
| Silo QEMU fixture | Native S3-compatible test service `RELEASE.2026-09-16T00-00-00Z` from `silo_20260916000000.0.0_linux_amd64.tar.gz`, SHA-256 `381e745510a8fb64323d7bb3207f95984b7f4ed826f4fcad318f97683c420c73`. The guest loader verifies executable SHA-256 `a601d12c92f67e1f283e4b5da9a341c6dae965b6c013fb6abe2274f13950a113`. The release archive carries an AGPLv3 `LICENSE` and a `NOTICE` attributing MinIO and Silo changes. |

The NGINX and Silo fixtures stage digest-checked executables for guest tests. Their package and release notices identify the inputs and remain separate from the five NetBranch binaries' inventory. [Donor E2E reproduction](../../tests/integration/guest/STAGE08.md#native-donor-end-to-end-checks) · [Native store staging](../../tests/integration/guest/STAGE02.md)

For the Dashboard runtime and browser fixture procedures, see [native Dashboard](../../infrastructure_files/native/dashboard/README.md). The source-tree notice verification and Linux Go module inventory apply to the listed binaries and versions. Collect each native component’s notices with the source and build inputs used for your distribution.
