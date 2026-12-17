<!-- licenses-v0.85.1.md|docs/ha-parity/licenses-v0.85.1.md|rev 4.2.0 -->
# NetBranch license and asset provenance

NetBranch derives from [NetBird v0.85.1](https://github.com/netbirdio/netbird/releases/tag/v0.85.1). The reference [commit](https://github.com/netbirdio/netbird/tree/27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31) is `27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31`. The upstream archive reconstructs Git tree `881592761860d8b9dbfbd3fbdb453a104b720ec4`. The [source comparison](../../ALTERATIONS.md) lists changed paths, including renamed assets.

## Notices preserved from NetBird

The following files retain the upstream Git blob and file mode. This inventory describes the files shipped in the source tree. Each license and notice remains authoritative for its own scope.

| Scope | Files |
| --- | --- |
| Project attribution | [LICENSE](../../LICENSE), [AUTHORS](../../AUTHORS), [CONTRIBUTOR_LICENSE_AGREEMENT.md](../../CONTRIBUTOR_LICENSE_AGREEMENT.md) |
| License texts and mapping | [AGPL-3.0.txt](../../LICENSES/AGPL-3.0.txt), [BSD-3-Clause.txt](../../LICENSES/BSD-3-Clause.txt), [REUSE.toml](../../LICENSES/REUSE.toml) |
| AGPLv3 component texts | [Combined](../../combined/LICENSE), [Management](../../management/LICENSE), [Proxy](../../proxy/LICENSE), [Relay](../../relay/LICENSE), [Signal](../../signal/LICENSE), [IDP migration tool](../../tools/idp-migrate/LICENSE) |
| Inter font notice | [OFL.txt](../../proxy/web/src/assets/fonts/OFL.txt) |

The root BSD 3-Clause notice credits NetBird GmbH and AUTHORS for 2022–2026 and names four AGPLv3 directories. The proxy and IDP migration tool also have dedicated license files. Consult the individual texts when selecting components for distribution.

## Additional components in the fork

| Component | Local records |
| --- | --- |
| Android integration | [GPLv3](../../client/android/app-integration/LICENSE) |
| Management integrations | [GPLv3](../../management/internals/integrations/LICENSE) and [adaptation notice](../../management/internals/integrations/NOTICE) |
| Signal dispatcher | [BSD 3-Clause](../../signal/dispatcher/LICENSE) and [adaptation notice](../../signal/dispatcher/NOTICE) |

## Asset comparison

A renamed file qualifies as byte-identical here only when the Git blob and mode still match the original.

| Upstream path | Current disposition |
| --- | --- |
| `client/ui/assets/` | All 54 assets retained, 53 with renamed paths |
| `client/ui/build/appicon.icon/`, `client/ui/build/darwin/icons.icns`, `client/ui/build/windows/icon.ico` | Four assets retained at the original paths |
| `client/ui/frontend/src/assets/` | All eight assets retained, three with renamed paths |
| `proxy/web/src/assets/` | All six assets retained, two with renamed paths |
| `proxy/web/dist/` | Five assets retained byte-for-byte, including one renamed path. The generated JavaScript, CSS and HTML differ. |
| `docs/media/` | Four assets retained at the original paths |
| `idp/dex/web/themes/` | Four theme assets removed with the embedded identity provider |

The proxy retains both regular and italic Inter fonts and the Inter SIL Open Font License notice. The desktop Inter Variable and JetBrains Mono font files contain their own copyright and OFL records.

## Release collection

The [Go license collector](../../release_files/collect-licenses.sh) follows the fork's module path. The [Web license collector](../../proxy/web/scripts/third-party-licenses.mjs) retains its original blob and mode. The proxy package manifest and npm lockfile and the desktop pnpm lockfile match upstream. The desktop package name changed to `netbranch-ui`. Generate the dependency notice inventory from the actual linked binaries, build tags and bundled assets for each distribution.

The [upstream release workflow](https://github.com/netbirdio/netbird/blob/27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31/.github/workflows/release.yml) credited NetBird GmbH in Windows executable metadata. Preserve that attribution in native Windows packaging. The fork maintains its own [license dependency workflow](../../.github/workflows/check-license-dependencies.yml).
