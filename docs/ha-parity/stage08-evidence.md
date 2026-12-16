<!-- stage08-evidence.md|docs/ha-parity/stage08-evidence.md|rev 1.0.0 -->
# NetBranch qualification evidence

This document records the earlier qualification, including the installer available at the tested revision. Follow the [current native installer guide](../../infrastructure_files/native/INSTALLER.md) for production use.

The [Ubuntu installer and remote PostgreSQL TLS record](ubuntu-remote-postgresql-tls.md) covers the separate installer qualification on a mixed Ubuntu and Debian topology.

## Tested source and inputs

The final stage starts from the [Stage 07 merge](https://github.com/bitwisexornot/netbranch/commit/1a5e9c80c40bedce894418bdd7de8dad7ea769e4), tree `17a583438161fb82c76e4b8d946b9f0f06f01bd0`. The [archived upstream baseline](https://github.com/bitwisexornot/netbranch/tree/v0.85.1) is commit `27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31`, tree `881592761860d8b9dbfbd3fbdb453a104b720ec4`, archive SHA-256 `f640190616210f9eb9553c0f5dcb387e73e7d1b642441a72f4201714fec5508f`. The legacy fork comparison starts at `f1cf7f6b9d91ffd17aeb83f81ee61c351cd88442`. See [the canonical path inventory](../../ALTERATIONS.md) and [the legacy overlay crosswalk](fork-path-disposition.md).

| Input | Effective pin |
| --- | --- |
| Guest | Debian 13 Trixie amd64 cloud build `20261209-2687`, SHA-256 `003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0`, kernel `6.12.121+deb13-cloud-amd64` |
| Virtualization | Full-system QEMU `10.0.13`, TCG, clean writable overlays, guest Internet egress disabled by the runner |
| Host compilation | Go `1.26.10`, ordinary optimizer and native `-O1` for this recorded qualification |
| Runtime inputs | Redis `8.12.2`, coturn `4.19.2`, Traefik `3.8.2`, supplied PostgreSQL `17.11` and Debian ICU packages staged separately |
| Dependency and license details | [Runtime, build and linked dependency inventory](stage08-dependencies.md) |
| Operator entry point | [Native systemd installer](../../infrastructure_files/native/INSTALLER.md), [deployment guide](../BUILD_DEPLOY.md), [upgrade and rollback](stage07-upgrade.md) |

## GitHub review chain

| Stage | Pull request | Merge into `main` |
| --- | --- | --- |
| 01 | [#1](https://github.com/bitwisexornot/netbranch/pull/1) | `8840957875b1ab663e1df84cebb9524c24d22b40` |
| 02 | [#2](https://github.com/bitwisexornot/netbranch/pull/2) | `bdbd3020f91b7de5c3ebfbb6e1b71d0fcf762222` |
| 02 follow-up | [#3](https://github.com/bitwisexornot/netbranch/pull/3) | `0069fbab4239d7e4e7c5b3fe702f3ff1b873b4cd` |
| 03 | [#4](https://github.com/bitwisexornot/netbranch/pull/4) | `e9ef7d10a8a633f01aa644928ffa373668302625` |
| 04 | [#5](https://github.com/bitwisexornot/netbranch/pull/5) | `f642952d004e83ddad44107bc5e5e8769921d6e7` |
| 05 | [#6](https://github.com/bitwisexornot/netbranch/pull/6) | `6674a53c986415cd2058c8c4ca653e2b4f184e23` |
| 06 | [#7](https://github.com/bitwisexornot/netbranch/pull/7) | `a95021e4fe57969a5ad718824ab2e0566e2d0df7` |
| 07 | [#8](https://github.com/bitwisexornot/netbranch/pull/8) | `1a5e9c80c40bedce894418bdd7de8dad7ea769e4` |
| 08 | [#9](https://github.com/bitwisexornot/netbranch/pull/9) | Stage 08 PR publication record |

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

## Historical qualification binaries

Fresh candidate executables were linked from the Stage 07 product sources using the pinned toolchain. These are v0.85.1-derived qualification builds with the source-default version marker. Build the operator release with an explicit version as documented in the [deployment guide](../BUILD_DEPLOY.md). [Effective linked modules and build identities](stage08-dependencies.md)

| Binary | SHA-256 |
| --- | --- |
| `netbranch-server` | `4ada67da0bfa734cbada16f795d68e0742b238f63aea2890cbc041841ba8886c` |
| `netbranch-management` | `031b027713184e0ae57d5a1d595f68054516abbd317ca131923657cb39fad30b` |
| `netbranch-signal` | `270c93dab67dbd10081e5c12e4383b46626dd747031686691e42950177c7d2c6` |
| `netbranch-relay` | `b0dc173b355352dcd134a22e321ce8af276e824bc88786f101254b3358aa2808` |
| `netbranch` | `d372ac35241c304e6c5b00855f27d93d4f825d43c47d49dfb746c5392773d2ab` |

The frozen original fork server and Linux peer are comparison inputs. The legacy server SHA-256 is `89147ae4dabda853e49d349589138917cb05fb15f56d99e22045424cd873eb70`. The legacy peer SHA-256 is `8b2576bbcc4faabb4c56535a6668f6bd131c695e55c34c07fa3748f5fda4773f`. The Stage 06 rolling control is Combined SHA-256 `f97cf38efde0eae607096ff92297341094a39d8a575942b96bc1b9fe44da93ca`.

## Qualification topology and reproduction

The final Management and Signal soak uses two independent guest kernels. The left guest hosts the only PostgreSQL, Redis and Traefik instances in the soak and one Combined Management and standalone Signal replica. The right guest hosts the other Management and standalone Signal replica. A native Relay serves both peers through TLS WebSocket on the edge. Each guest has its own peer daemon and isolated peer network. Companion guests use native packages and services without Docker. The managed failure sequence separates process loss from shared datastore and ingress loss. [Stage 08 fixtures](../../tests/integration/guest/STAGE08.md) · [Coverage against legacy and donor contracts](stage08-coverage.md)

A QEMU `run.json` manifest records the locked image digest, QEMU version and acceleration, node inventory, staged archive and executable digests, and each guest action with its elapsed time and outcome. The qualification summary records each retained manifest and action digest. The exported evidence excludes fixture secret material. [QEMU runner and evidence format](../../tests/integration/README.md)

## Focused, compatibility and browser results

- The native store and focused guest passed all 17 suites in 156.995 s. It recorded 230 regular and 41 race-instrumented test and subtest passes. Native PostgreSQL, Redis and Silo backed the store tests. The privileged Linux suites exercised nftables, DNS and routes. Three PostgreSQL-specific assertions skipped their SQLite variants and passed against PostgreSQL.
- The compatibility guest finished a fresh SQLite application run in 37.312 s and an archived-to-current SQLite cutover in 23.597 s. Both peer generations synchronized. The ownership and peer identity, WireGuard key and overlay address survived the cutover. The current embedded issuer completed both OAuth authorization code with PKCE and device authorization.
- An isolated Chromium `159.0.8154.59` run passed in 117.145 s. Native Traefik and Combined served HTTPS with HTTP/2, Dex code login, and authenticated account and peer pages. The browser verified CSP, the static contract and WASM initialization. This run exercised one Combined backend. Remote SSH through a browser-backed peer remains unverified.
- The deterministic donor end-to-end guest passed ten actions in 356.229 s. It exercised 20 named Go tests, 22 subtests and two daemon HTTP/JSON assertions. The selected cases covered MCP, Agent Network controls and local providers, reverse proxy, remote jobs, offline and online nblink, and the Linux daemon. The nblink action selected ordinary forwarding, policy and persistence flows. [Donor reproduction](../../tests/integration/guest/STAGE08.md)
- Native coturn 4.19.2 passed 12 protected-configuration tests and subtests, plus a native service run in 57.543 s. The guest checked its service identity and permissions, independent STUN, encrypted Management-issued UDP TURN allocation, bidirectional UDP transfer, credential refresh and expiry refusal, two-secret overlap, and redacted logs. Both Combined and standalone Management issued usable credentials. TURN over TCP, TLS and DTLS and external NAT behavior remain unverified. [Native TURN guide](../../infrastructure_files/native/TURN.md)
- The mixed-version native traffic action passed in 33.593 s. The older and current peers carried bidirectional direct WireGuard traffic, and the current peers carried forced NetBranch Relay traffic. A separate standalone action in the guest passed in 71.451 s. It verified private and legacy listener bindings, embedded OIDC, both Management and Signal protocol entry points, Relay readiness and WebSocket negotiation, and credential redaction. [Compatibility fixture](../../tests/integration/guest/STAGE02.md) · [Standalone fixture](../../tests/integration/guest/STAGE06.md)

## Legacy cutover, compatible rolling replacement and restore

The clean installer guest passed three independent actions. The native lifecycle action passed 12 named checks in 267.687 s. It covered first activation, repeat activation, listener and configuration refusal, readiness rollback, interruption recovery, failed-stop journaling and keeping the committed generation and its running service invocations. The isolated offline preflight passed 11 checks in 279.499 s, including source validation, release verification and rejection of inconsistent inputs.

PostgreSQL commissioning passed three named checks in 115.203 s. The fixture activated PostgreSQL through its native readiness gate, provisioned separate least-privilege roles, and activated the current Management stack. The owner login, Management and activity records and database role identities persisted across restart. Guest logs passed the credential redaction check. [Native installer](../../infrastructure_files/native/INSTALLER.md) · [Store initialization](stage03-postgresql.md)

The upgrade guest ran the original fork server and peer as historical controls, the Stage 06 rolling control and the fresh Stage 08 candidate. The original-to-current maintenance cutover took 29.811 s. Both peer profiles retained their identities and the owner, scoped PAT, policy, route, activity records and legacy proxy credential remained usable. The compatible Stage 06 to Stage 08 rolling replacement took 34.418 s with two separately stoppable Management processes sharing state in one guest.

The clean restore rebuilt the three PostgreSQL databases and reinstated the original binaries and matching protected files. Recovery through authenticated validation took 41.257 s. One intentionally acknowledged write inside the observed 64.818 s post-checkpoint window and its activity entry were absent from the restored state. Redis retained its authority during this rehearsal. The separate soak exercises a Redis interruption and reconvergence. [Operational runbook](stage07-upgrade.md)

## Paired HA soak and fault recovery

The complete run passed 20 named guest checks in 494.506 s. It enrolled two real peers with a shared Management transport identity, used both private Signal replicas, verified bidirectional direct WireGuard and forced authenticated Relay WebSockets, and took eight bidirectional traffic samples over 99.560 s. The post-restart OAuth credential authorized the same owner through both backends and the edge. The ingress audit recorded four Management and five Signal HTTP/2 stream completions with the expected field and secret handling.

| Controlled fault | Measured observation |
| --- | --- |
| Occupied Management process and worker loss | Both streams reconverged and carried real traffic on the survivor in 17.204 s. A subsequent write through the restarted replica changed the policy seen by both peers. |
| Occupied standalone Signal replica loss | Both streams reached the surviving Signal replica and carried real peer traffic in 8.995 s. |
| Shared Redis interruption | Signal lease expiry was observed by 15.171 s. Both live Management maps removed and restored peer membership while Redis wakeups were unavailable. Signal readiness and peer traffic returned in 32.670 s. |
| Shared PostgreSQL interruption | Both writes were refused with HTTP 401. After restart, authenticated requests returned on both private backends at 4.071 s and through TLS at 4.217 s from the fault. The outage marker was absent, both repeated writes persisted, and real peer traffic recovered in 12.491 s. |
| Edge loss and ordered restart | Private control endpoints remained ready during edge-only loss. The ordered cold restart brought up PostgreSQL, Redis, Signal and Management, then Traefik. Edge readiness returned at 57.009 s and two-peer traffic with fresh owner authentication at 93.133 s. |

An earlier paired attempt lost SSH after its front-door checks. The next attempt passed the peer, Management, Signal and Redis checks, then observed HTTP 503 after the private readiness path answered and before authenticated public API recovery. The final fixture polls authenticated PostgreSQL-backed readiness on each backend and the public edge before checking for partial writes and replaying the same mutation. The complete replay used disk-backed temporary overlays.

The complementary native Signal matrix passed 13 named checks in 62.183 s with the fresh standalone Signal and Combined builds. It verified real authenticated cross-guest delivery, independent legacy listeners, per-peer lease expiry and renewal, stale-disconnect protection, namespace isolation, bounded local delivery during Redis loss, reconnect after recovery, and clean shutdown. [Native Signal matrix](../../tests/integration/guest/STAGE04.md)

## Qualification decision

**Stage 08 passed the required Debian 13 QEMU qualification gates.**

This run covered Debian 13 amd64 and the recorded fault workload. The single PostgreSQL, Redis and edge services remain availability dependencies. Data-tier replica failover, production load, Ubuntu 26.04, additional desktop platforms, credentialed external providers, browser SSH through WASM, external NAT, and TURN over TCP, TLS and DTLS were outside this run's verified scope. Prior integrated Stage 05 measurements and fresh focused tests support the Management assertions that the two-peer soak exercises separately. The release used fresh v0.85.1-derived binaries with the source-default version marker. The deployment guide records version stamping. The dependency and notice inventory identifies which notices apply to the tested binaries.

The first browser and paired attempts lost SSH. The intermediate paired attempt recorded HTTP 503 before authenticated public PostgreSQL readiness. The isolated browser and disk-backed paired replays passed. The earlier Stage 06 post-restart HTTP 401 remains unexplained. The exact Stage 08 replay returned HTTP 200 on both private backends and the edge after a new login.

## Retained run checksums

| QEMU lane | Result | Guest action time | Manifest SHA-256 | Action log SHA-256 in order |
| --- | --- | --- | --- | --- |
| Legacy and current SQLite client and upgrade | PASS | 37.312 s, 23.597 s | `755f29d980acc26c1522850f0dea4a082c8c8b34461e2f1b62676d511c7d35e7` | `541e081f60859f9a52cd95c99347b7f6d6a741e109972afccfc88b1212defd72`, `9acbec41c13591c2b53d27948693202774ade95b918f63ce39b0d999b102f609` |
| Native stores, focused tests and race | PASS | 156.995 s | `643568cb0cec2dd6fab1ac53423cd9dae5f66d6d4c2b5a43aba4676d3e201367` | `7fa85e730960828f52821242ac3b1e4bb32263bb2bde499883f89223815412e2` |
| Paired soak first attempt | FAIL | 150.353 s | `2ccf18c1bae157c17512869228d30b168a3f20f63d50dc638498223fbdc4b0f9` | `438ca274e48cd134f163adb4fdbc71353d9f3060b2318a5ea292f86bd2a860c9` |
| Paired soak before authenticated edge readiness gate | FAIL | 381.093 s | `74ada046f382c7c30beec858ac4b91510ef873deaddab68578642c03c689f99d` | `ba6856ed58104a53166597ed14d4fe671899e2df83d14824617a4f2ebb6b692e` |
| Dashboard first attempt | FAIL | — | `595040826569391496faded947b5f58d8859035e498cb23b40fe694c87e2f9bb` | — |
| Dashboard isolated replay | PASS | 117.145 s | `20faf9162990d9504f7385b124f74c59f46b174cde1ecbedc260d568d8d3ea88` | `163449e874ab18238947c0a58e4afd356d27badf2eb783bdfd399482713fbb40` |
| Native clean install and recovery | PASS | 267.687 s, 279.499 s, 115.203 s | `ebbc637ffa941587db43a28377a0cdbe1af402e4ca23fcad55dbf977e7549f8d` | `bc3ad80d1b4d83c74e76c3a07cd34cc5afebb74fcff411b4a936e3502abcfea7`, `fc08f1b83da11480ec3c002730e9ee2427c8d5e9c12990544faaad7c4ee4a354`, `ad6dfb651d52e524bbcce405ee77a850a5f19902f3a407efa84c391362fbd5e2` |
| Legacy upgrade, compatible rolling and restore | PASS | 155.036 s | `bea1e34cf6a946f6572703e3bb174ebceaf51a075bde342b421be148e622264c` | `1535fe61e1bf156274c783215d0b4e505a88ef56056836ca927710b3b47f3921` |
| Deterministic donor E2E and daemon IPC | PASS | 8.250 s, 15.029 s, 15.123 s, 50.561 s, 25.603 s, 24.173 s, 22.951 s, 27.394 s, 156.945 s, 10.200 s | `bcbcf48d2f7b30e180a21e198cbf50e66ec1ca64272030d9d4c965a885afdd7f` | `0b54cb31eb13e5443daf56a5678c006d8949449a72c2a7137075dd126edab95e`, `a938ac8cada9a3cf399aed651bd105198f88e7cef94e06338007d4e662c4b7fa`, `c2ad6e0dc8200f8ec0894dd58c6b077702f29ad484ef879adda35bd93f4bbeb6`, `775d93c02724c53b804c36bda8f4c475d03cd7141fd3414c2366ced8bc54b51d`, `1ae7d89b20d8485fa0e50bd786afe5c0b846f4dedc97b451820345150cdfe134`, `d9236c9bf3280b42ed67f507551bd07b8533b92799fc54b8c0d0398d897bc473`, `0628ab87b8e1202e385b61e8b441d1662daf8ba9660277aef7a9ebdb75a18847`, `b5adbbc5a95c5b9dafe1e40d2da08ffa2757027539a6e3cea21d2f7804505bc7`, `20304993cd7b26392f19e7d328af851c8558f26f9b69c2879e71fafb60042a33`, `6bea7309749537bfe764e15284830b5647de8435c4a3c69ff57d04382abac54b` |
| Native TURN | PASS | 1.577 s, 57.543 s | `4eb0dca0b2ecb9e783b2c2ee94d0c0a8a743bbd870ba211a68a2bb407d619a46` | `c3daf95297d35b53126805fd6d40fd7c5b6b0d13b3dfe8f28e88faa92c1d740c`, `176d4172d4eb6641db9b3408caa365a68ea04d204183b78d91e83410752d97f8` |
| Complete paired HA soak and fault recovery | PASS | 494.506 s | `4f57d51b7dee5ff87f722280374886151f23c9d88fae3da95a298580961ee520` | `0761fea56e920652d6df186016c25ea2ed864112169fe0f718869f4cfe84ff78` |
| Mixed-version traffic and standalone protocol listeners | PASS | 33.593 s, 71.451 s | `656fb7546702c3f447a9f6a89001993266d3e4ee95bc62e62fab7e17cd8992a3` | `3ed692886d8ca3c7676a0581a1c7845cc1c72631161a46698df4bf2f586be21d`, `7de5a345cc86b26e8247c2af1bd8491c8d4ccac5faae1cceaf2bce1f765d5184` |
| Native Signal replica, lease and namespace matrix | PASS | 62.183 s | `74e8a4bc5df0f65016b81b05c05433e7d057aa17391e3fdf60712a82903c8f33` | `a00ef71233d9b94627ce7d9490e71a3034abfa8b0ae2f2ee6ae193002f5ccd03` |
