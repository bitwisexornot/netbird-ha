<!-- stage08-evidence.md|docs/ha-parity/stage08-evidence.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# NetBird HA qualification evidence

## Tested source and prerequisites

The final stage starts from the [Stage 07 merge](https://github.com/bitwisexornot/netbird-ha/commit/1a5e9c80c40bedce894418bdd7de8dad7ea769e4), tree `17a583438161fb82c76e4b8d946b9f0f06f01bd0`. The [archived upstream baseline](https://github.com/netbirdio/netbird/tree/v0.85.1) is commit `27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31`, tree `881592761860d8b9dbfbd3fbdb453a104b720ec4`, archive SHA-256 `f640190616210f9eb9553c0f5dcb387e73e7d1b642441a72f4201714fec5508f`. The legacy fork comparison starts at `f1cf7f6b9d91ffd17aeb83f81ee61c351cd88442`. See [the canonical path inventory](../../ALTERATIONS.md) and [the legacy overlay crosswalk](fork-path-disposition.md).

| Input | Effective pin |
| --- | --- |
| Guest | Debian 13 Trixie amd64 cloud build `20261209-2687`, SHA-256 `003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0`, kernel `6.12.121+deb13-cloud-amd64` |
| Virtualization | Full-system QEMU `10.0.13`, TCG, clean writable overlays, guest Internet egress disabled by the runner |
| Host compilation | Go `1.26.10`, ordinary optimizer, xPack GCC `15.2.0-1` with native `-O1`, at most eight shared compile jobs |
| Reused binary archive | `netbird-ha-dependencies-debian13-amd64.tar.xz`, SHA-256 `ed568d38660a049618189b15b0899c73e16e12a4648a1e4d2e99cb2d7cec5324` |
| Runtime inputs | Redis `8.12.2`, coturn `4.19.2`, Traefik `3.8.2`, supplied PostgreSQL `17.11` and Debian ICU packages staged separately |
| Dependency and license details | [Runtime, build and linked dependency inventory](stage08-dependencies.md) |
| Operator entry point | [Native systemd installer](../../infrastructure_files/native/INSTALLER.md), [deployment guide](../BUILD_DEPLOY.md), [upgrade and rollback](stage07-upgrade.md) |

## GitHub review chain

| Stage | Pull request | Merge into `main` |
| --- | --- | --- |
| 01 | [#1](https://github.com/bitwisexornot/netbird-ha/pull/1) | `8840957875b1ab663e1df84cebb9524c24d22b40` |
| 02 | [#2](https://github.com/bitwisexornot/netbird-ha/pull/2) | `bdbd3020f91b7de5c3ebfbb6e1b71d0fcf762222` |
| 02 follow-up | [#3](https://github.com/bitwisexornot/netbird-ha/pull/3) | `0069fbab4239d7e4e7c5b3fe702f3ff1b873b4cd` |
| 03 | [#4](https://github.com/bitwisexornot/netbird-ha/pull/4) | `e9ef7d10a8a633f01aa644928ffa373668302625` |
| 04 | [#5](https://github.com/bitwisexornot/netbird-ha/pull/5) | `f642952d004e83ddad44107bc5e5e8769921d6e7` |
| 05 | [#6](https://github.com/bitwisexornot/netbird-ha/pull/6) | `6674a53c986415cd2058c8c4ca653e2b4f184e23` |
| 06 | [#7](https://github.com/bitwisexornot/netbird-ha/pull/7) | `a95021e4fe57969a5ad718824ab2e0566e2d0df7` |
| 07 | [#8](https://github.com/bitwisexornot/netbird-ha/pull/8) | `1a5e9c80c40bedce894418bdd7de8dad7ea769e4` |

The Stage 02 mailbox covers the donor import in PR #2 and the native client DNS follow-up in PR #3. Each earlier mailbox checksum was compared to its delivery record. A clean `git am` replay on each stated base reproduced the exact published head tree, including file modes. The Stage 02 replay retained the donor's original whitespace.

| Stage | Mailbox base | Published head | Replayed tree | Mailbox SHA-256 |
| --- | --- | --- | --- | --- |
| 01 | `f1cf7f6b9d91ffd17aeb83f81ee61c351cd88442` | `89b51100b87ea20a2c08e5c92a64b82be629b3f1` | `96b9778a4a4761b2f31bf453f181ec5e575ca5b0` | `94cd49e9693901797bed1b139bdf5badec1321ba41a310764877bfd4870140bb` |
| 02 | `8840957875b1ab663e1df84cebb9524c24d22b40` | `2aed377898312193ecf5fc70e89669b1cc0d674f` | `8a381cce0c88de66d60c57cc67c8016b825a8aaa` | `c034f6f8c2f165459aabbbcc553f00634003f25f214e0af8c1ab33e50b78d07b` |
| 03 | `0069fbab4239d7e4e7c5b3fe702f3ff1b873b4cd` | `d232f09a5b7cea8fd4aa84f59acdc65d6e70b876` | `f0e7bd0e6c6104571b01a5b1bc4ad90f6a278384` | `860c4d7a475ed98a4329f6ff4724265b201bfcda2ce87c54293f0c1aa340afd6` |
| 04 | `e9ef7d10a8a633f01aa644928ffa373668302625` | `82408d3a69f1499c106244e9ff41de542d9a1dd4` | `dfd823f3c4bce7e6afcb2fc7841597eccce1b882` | `da75cce27d7db15cda0f7f63563f43e18ad7d2dfc784642564ca88454ccabd96` |
| 05 | `f642952d004e83ddad44107bc5e5e8769921d6e7` | `5d4eedfba9f5ad0256d70a9e4a147fc9adfa4e18` | `59d5e6be8442020d70a69a3ceef5e567594342ed` | `20fb2614e343b2c843e44b2762f629b75e6ac5a7ee1362fa68270fbef0953117` |
| 06 | `6674a53c986415cd2058c8c4ca653e2b4f184e23` | `265254c70fdee5e595de6c71caa8e99b8532b9bd` | `ff16f4c69c3b07e1f374321bfa3208e90da2d644` | `15fcba6eb2e279884a1054ac3ebbf813de270846f0fb3563f2e066a960311b07` |
| 07 | `a95021e4fe57969a5ad718824ab2e0566e2d0df7` | `676e2c34f496cd977d299f5e42cea93443cbdcc3` | `17a583438161fb82c76e4b8d946b9f0f06f01bd0` | `7b31e8fdd36331a80085fcd5d1abba515031f5fc61604d5f9fa8725d8421bcfd` |

## Current product artifacts

Fresh candidate executables were linked from the Stage 07 product sources using the pinned toolchain. These are v0.85.1-derived qualification builds with the source-default version marker. Build the operator release with an explicit version as documented in the [deployment guide](../BUILD_DEPLOY.md). [Effective linked modules and build identities](stage08-dependencies.md)

| Binary | SHA-256 |
| --- | --- |
| `netbird-server` | `4ada67da0bfa734cbada16f795d68e0742b238f63aea2890cbc041841ba8886c` |
| `netbird-management` | `031b027713184e0ae57d5a1d595f68054516abbd317ca131923657cb39fad30b` |
| `netbird-signal` | `270c93dab67dbd10081e5c12e4383b46626dd747031686691e42950177c7d2c6` |
| `netbird-relay` | `b0dc173b355352dcd134a22e321ce8af276e824bc88786f101254b3358aa2808` |
| `netbird` | `d372ac35241c304e6c5b00855f27d93d4f825d43c47d49dfb746c5392773d2ab` |

The frozen original fork server and Linux peer are comparison inputs. The legacy server SHA-256 is `89147ae4dabda853e49d349589138917cb05fb15f56d99e22045424cd873eb70`. The legacy peer SHA-256 is `8b2576bbcc4faabb4c56535a6668f6bd131c695e55c34c07fa3748f5fda4773f`. The Stage 06 rolling control is Combined SHA-256 `f97cf38efde0eae607096ff92297341094a39d8a575942b96bc1b9fe44da93ca`.

## Qualification topology and reproduction

The final Management and Signal soak uses two independent guest kernels. The left guest hosts the only PostgreSQL, Redis and Traefik instances in the soak and one Combined Management and standalone Signal replica. The right guest hosts the other Management and standalone Signal replica. A native Relay serves both peers through TLS WebSocket on the edge. Each guest has its own peer daemon and isolated peer network. Companion guests use native packages and services without Docker. The managed failure sequence separates process loss from shared datastore and ingress loss. [Stage 08 fixtures](../../tests/integration/guest/STAGE08.md) · [Coverage against legacy and donor contracts](stage08-coverage.md)

A QEMU `run.json` manifest records the locked image digest, QEMU version and acceleration, node inventory, staged archive and executable digests, and each guest action with its elapsed time and outcome. The qualification summary records each retained manifest and action digest. The exported evidence excludes fixture secret material. [QEMU runner and evidence format](../../tests/integration/README.md)

## Focused, compatibility and browser results

- The native store and focused guest passed all 17 suites in 156.995 s. It recorded 230 regular and 41 race-instrumented test and subtest passes. Native PostgreSQL, Redis and Silo backed the store tests. The privileged Linux suites exercised nftables, DNS and routes. Three PostgreSQL-specific assertions skipped their SQLite variants and passed against PostgreSQL.
- The compatibility guest finished a fresh SQLite application run in 37.312 s and an archived-to-current SQLite cutover in 23.597 s. Both peer generations synchronized. The ownership and peer identity, WireGuard key and overlay address survived the cutover. The current embedded issuer completed both OAuth authorization code with PKCE and device authorization.
- An isolated Chromium `159.0.8154.59` run passed in 117.145 s. Native Traefik and Combined served HTTPS with HTTP/2, Dex code login, and authenticated account and peer pages. The browser verified CSP, the static contract and WASM initialization. This run exercised one Combined backend. Remote SSH through a browser-backed peer remains unverified.

## Legacy cutover, compatible rolling replacement and restore

The upgrade guest ran the original fork server and peer from the verified binary archive, the Stage 06 rolling control and the fresh Stage 08 candidate. The original-to-current maintenance cutover took 29.811 s. Both peer profiles retained their identities and the owner, scoped PAT, policy, route, activity records and legacy proxy credential remained usable. The compatible Stage 06 to Stage 08 rolling replacement took 34.418 s with two separately stoppable Management processes sharing state in one guest.

The clean restore rebuilt the three PostgreSQL databases and reinstated the original binaries and matching protected files. Recovery through authenticated validation took 41.257 s. One intentionally acknowledged write inside the observed 64.818 s post-checkpoint window and its activity entry were absent from the restored state. Redis retained its authority during this rehearsal. The separate soak exercises a Redis interruption and reconvergence. [Operational runbook](stage07-upgrade.md)
