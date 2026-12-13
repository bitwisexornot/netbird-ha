<!-- licenses-v0.85.1.md|docs/ha-parity/licenses-v0.85.1.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# NetBird 0.85.1 license and asset provenance

The donor is the signed NetBird `v0.85.1` commit `27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31` and tree `881592761860d8b9dbfbd3fbdb453a104b720ec4`. The Stage 02 inventory compares Git blob IDs and entry modes against this tree. [NetBird 0.85.1 release](https://github.com/netbirdio/netbird/releases/tag/v0.85.1)

## Notices and license boundaries

| Scope | Preserved donor paths | Result |
| --- | --- | --- |
| Repository license and attribution | `LICENSE`, `AUTHORS`, `CONTRIBUTOR_LICENSE_AGREEMENT.md` | Exact blobs and modes. The imported root BSD 3-Clause notice carries the donor's 2022–2026 attribution. |
| License texts and mapping | `LICENSES/AGPL-3.0.txt`, `LICENSES/BSD-3-Clause.txt`, `LICENSES/REUSE.toml` | Exact blobs and modes. The upstream REUSE metadata remains as supplied. |
| Component notices | `combined/LICENSE`, `management/LICENSE`, `proxy/LICENSE`, `relay/LICENSE`, `signal/LICENSE`, `tools/idp-migrate/LICENSE` | Exact AGPLv3 license text and modes in all six component directories. |
| Proxy Web font notice | `proxy/web/src/assets/fonts/OFL.txt` | Exact Inter SIL Open Font License 1.1 text and mode. |
| Release collection | `release_files/collect-licenses.sh`, `proxy/web/scripts/third-party-licenses.mjs` | Exact scripts and modes. The shell collector records the linked Go module terms and standard-library terms. The Web collector uses the pinned npm dependency metadata, installed package notices, and the proxy Inter OFL text. |
| Web dependency metadata | `proxy/web/package.json`, `proxy/web/package-lock.json`, `client/ui/frontend/package.json`, `client/ui/frontend/pnpm-lock.yaml` | Exact manifests and lockfiles for both imported frontends. |

The inherited notice and attribution files govern their stated scopes. The retired legacy `original_readme.md` restated the root and component license terms. The corresponding license files remain in the imported tree.

## Asset provenance

| Asset tree or leaf | Donor payloads checked | Result |
| --- | ---: | --- |
| `client/ui/assets/` | 54 | Exact blobs and modes |
| `client/ui/build/appicon.icon/`, `client/ui/build/darwin/icons.icns`, `client/ui/build/windows/icon.ico` | 4 | Exact blobs and modes |
| `client/ui/frontend/src/assets/` | 8 | Exact blobs and modes |
| `proxy/web/src/assets/`, `proxy/web/dist/` | 14 | Exact source and built blobs and modes |
| `idp/dex/web/themes/`, `docs/media/` | 8 | Exact blobs and modes |

The proxy's regular and italic Inter fonts remain unchanged in both source and built assets. Their embedded name tables identify Inter 4.001 `git-66647c0bb` and SIL OFL 1.1. The desktop Inter Variable 4.001 `git-9221beed3` and JetBrains Mono 2.304 TTFs carry their own OFL 1.1 and copyright records in their embedded name tables. The donor desktop asset directory contains those TTFs and no separate OFL text. The proxy OFL file identifies the proxy font copy.

## Fork CI and retired packaging metadata

The fork carries its repository-scoped license dependency workflow at `.github/workflows/check-license-dependencies.yml`. It retains the internal import and external dependency checks while using fork workflow triggers and pinned Actions. This workflow is an intentional source-tree difference from the donor.

The retired upstream GitHub release workflow set the Windows executable copyright field to `NetBird GmbH` through `goversioninfo -copyright` for the client and GUI on amd64 and arm64. Preserve that attribution when the native packaging path emits Windows executable metadata. The donor invoked the proxy license collector through a GoReleaser build hook using `release_files/collect-licenses.sh -w`. Native release packaging can invoke the preserved collector with the target binaries, build tags, and locked front-end dependencies. [Pinned upstream release workflow](https://github.com/netbirdio/netbird/blob/27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31/.github/workflows/release.yml)

The Stage 02 check covers the tracked material and its Git modes. The final distribution's third-party notice inventory depends on the actual selected build graph and bundle contents.
