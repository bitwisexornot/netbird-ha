<!-- QUALIFICATION-261215.md|docs/QUALIFICATION-261215.md|rev 1.0.0 -->

# Identity revision 261215 qualification

**Engineering build `1.0.0-ha.1`, December 15, 2026. Hold production activation.** The new user identity protocol breaks compatibility with upstream NetBranch and the preceding HA fork. The tests below use a disposable synthetic site. There is no independently approved production principal inventory, field recovery measurement or third party vendor attestation in this record.

## Reproduce the build and guest

Use the [build instructions](BUILD_DEPLOY.md), [guest procedure](../tests/integration/guest/revision.md) and [installer observations](../tests/integration/guest/revision-evidence.md). The fork input was Git commit `47f81fd216715c028b701cb7dc6b7e21a0ebbb38`, tree `0632d38a42631c8abe673e264a1a4ddd72c4a4db`. The independent comparison of all 3,924 source paths found 3,892 ordinary files and 32 executables with matching blobs and modes. See [ALTERATIONS.md](../ALTERATIONS.md) for the separate comparison with the upstream NetBranch tag.

Host activity included compilation, archive inspection, source comparison, packaging and guest orchestration. Test executables ran in full-system QEMU on Debian 13 Trixie amd64. The database was the Debian `17.12-0+deb13u1` package. These guests used private test keys, disposable data and a test publisher. TLS between the local application and PostgreSQL traversed TCP on guest loopback. There was no cross-host PostgreSQL exercise for this revision. No containers participated.

The Linux Combined build used Go 1.26.10, `-mod=readonly -trimpath -buildvcs=false`, version `1.0.0-ha.1`, cgo enabled and native `-O2` flags. The linker ran serially to fit the lab. The [linked module list](combined-261215.tsv) records the 140 dependency versions and Go checksums reported by the executable. It covers the Combined binary only. It does not account for clients, the independently patched Dashboard or every transitive license obligation. Retain the [original licensing record](ha-parity/licenses-v0.85.1.md), the Android integration notice and the notices generated alongside the Dashboard export.

## Results by boundary

PASS applies only to the named checks. SKIP identifies an unavailable platform or integration. UNVERIFIED identifies a broader property that the completed checks cannot establish.

| Boundary | Result | Evidence and limits |
| --- | --- | --- |
| Service configuration | PASS | Four Combined checks covered file secrets, identity and peer-auth hostnames. Four standalone launch checks, three configuration tests for HA, protected secrets and TURN, and six offline conversion cases also passed. The initial peer-auth fixture omitted the mandatory profile. The corrected fixture passed. A writable fixture directory failed the unprivileged trust check. The corrected fixture uses a private parent and retains a refusal test. |
| Key publication and assertions | PASS | `shared/auth/jwt` ran under the race detector as an unprivileged guest user. All 18 top-level tests passed, 117 including subtests. Coverage includes separate route audiences, strict JSON and claims, transport policy, bounded key sets, refresh coordination, epoch and stale-publication refusal. |
| Management admission | PASS | Bound principal and client IP middleware, unresolved identity rejection and eight replay-hint tests including concurrency, expiry, backend error and raw credential refusal. The cache supplies no independent proof of access. |
| Stored identity and leases | PASS | Five PostgreSQL authority tests cover epoch ordering, group and binding checks, atomic receipts, sweep and extension, and block followed by rapid unblock. The initial owner and synthetic upgrade plans include wrong digest, replay, inventory drift, duplicate, cross-account and missing owner cases. |
| Installer | PASS | The [guest record](../tests/integration/guest/revision-evidence.md) identifies the exact programs per run. PostgreSQL used separate roles, SCRAM, TLS 1.3, hostname and CA validation. Plaintext, wrong hostname and wrong CA failed. The test included source and payload refusal, activation and local recovery. |
| Disabled access paths | PASS | All nine retired paths in `TestRetiredAuthRoutesUnavailable` were unavailable. Direct tests refused setup credentials, interactive proxy configuration and retired proxy RPCs. The earlier `proxy/internal/auth` run passed 98 tests. After removing the tunnel cache, all 25 selected proxy tests and eight focused Management RPC tests passed, including private-service withdrawal, absent or expired leases, failure to reach the database, disabled mappings and public routes. This does not commission an internet-facing proxy. |
| Native application | PASS | The standalone Management and CLI executables returned help under QEMU. The CLI version was `1.0.0-ha.1`. Linux tests covered portal login, factor handling, rotation and logout with a fixture, input limits, caller identity, profile and lease checks, blocked machine enrollment and SSH refusal. `TestMutationRecovery` lost the write reply, prevented an intervening mutation and recovered the encrypted receipt through a local gRPC fixture. |
| Dashboard edge | PASS | The pinned Dashboard donor was patched and exported with 42 HTML files. The guest exercised the production edge against test backends, including TLS 1.3, route boundaries, framing, credentials, quotas, rotation and logout. |
| Chromium and session logic | PASS | All six Node 20.19.2 session tests passed. Chromium 156.0.8078.79 exercised the exported Dashboard against the guard and two TLS fixtures. It covered keyboard login, required and invalid second factor, leading zeroes, API authorization, one rotation, ambiguous logout and credential absence from URL, HTML, cookies and browser storage. Supplemental probes covered two window sizes, tab separation, reload and a ten-second expiry. Firefox was unavailable. |
| Peer protocol | PASS | The Combined run produced 33 peer-probe records including setup and timing, with WireGuard-sealed RPCs and signed CLI assertions from a disposable publisher. Registration, receipt retrieval, conflict and foreign key refusal, extension, reconnect, initial map, logout and subsequent denial were observed. Logout to Management stream rejection measured 3,110 ms in the first run and 104 ms in the final run. These are two observations without a service-level guarantee. The cloned marker transition retained the deployment identity and rejected stale or divergent approvals. See the [guest evidence](../tests/integration/guest/revision-evidence.md) for the per-run limits. |
| Vendor origin | SKIP | No live independently administered issuer, portal service identities or vendor deployment was available. Test publisher signatures and simulated portal responses cannot establish production interoperability. |
| Windows and mobile | SKIP | Portal cross-compilation and the independently applicable Android integration patch are source work. No Windows service session, native desktop packaging, signed Android package, device VPN or marketplace qualification occurred. Unsupported login flows remain disabled. |
| Distribution and resilience | UNVERIFIED | No independent two-host failover, packet-level tunnel withdrawal, split-network recovery, restored production snapshot, signed native distribution or field target for recovery time and data loss. Legacy browser and setup-key integration suites are outside this test set. |

## Selected reproducibility records

| Item | SHA-256 |
| --- | --- |
| Linux CLI executable | `c3a47c7e97c9f118e7bad839995f26240c69b5a02044c15f97af7b398572e7fd` |
| Standalone Management executable | `e1d4beab1e74611cb840c9a66bcd671f47e5b97d074218728ed3e9ee5ffd4ede` |
| Race-enabled verifier executable | `6138093a4b63d87624527c92721c5b7c3dcd59175a32e77aed3773f790c1e4e2` |
| Verifier guest transcript | `73dfe3826d97e0cf65f949c4a05766d96bf1b4d9f196eb361ff467d30803e956` |
| Earlier reverse-proxy test executable | `5b184ce30fa4c21576e32d23e537d5e262c0f505d5a5c308441c9b4234f9ac8c` |
| Private tunnel middleware test executable | `38e1bc0fbe989d9eb2a12665e70d07519e8fdb02460a1544da6495f46b0b4dd4` |
| Tunnel Management RPC test executable | `94ee63499049059d120bb5c983592c8bcc133d79da7b260831a013a04c7a9a12` |
| Chromium primary transcript | `b010c9e0782d361ade229601e722abbd112da1ef5f2f84c8c4f26d3a300851ab` |
| Encrypted receipt recovery executable | `ead1c6ab15658f5aa048ee9ed7a0084ed2f7ab4ab042f7e7f610a9626f5aca9e` |

The original browser transfer and some SSH jobs failed under memory pressure. A separate guest also disconnected during installer preparation. These attempts supply no success evidence. The first HTTP integration build timed out. A subsequent compile and all nine route checks passed. An initial server build called the lease method on the general authorization interface. The corrected server uses the peer authority interface and denies access when absent. A guest restart or a later test pass never establishes what an interrupted command committed. Use the application receipt, release manifest and active process checks on recovery. A digest identifies one run. It cannot replace a signed approval or independent custody.

## Release decision

1. Keep public admission closed until both independent owners sign the configuration, mapping inventory and [cutover plan](COMMISSIONING.md). Two equal plan hashes alone do not demonstrate two independent signers.
2. Run the real two-origin identity service, key rollover, directory changes, live revocation, lost replies, account switching and recovery against matching clients. A previously issued JWT may remain acceptable through its bounded lifetime. Key freshness alone cannot reveal an individual logout.
3. Qualify two independent Management and Signal hosts, external PostgreSQL and Redis, peer devices, NAT and relay paths. Measure denial and removal on both ends of a live tunnel, including disconnected clients, after restoring state and during partition. A database withdrawal receipt alone does not prove packet withdrawal.
4. Validate real Firefox, Chromium, Windows, Linux desktop and Android behavior with a separate reviewer. Finish unattended renewal policy, signed builds, notice reconciliation, upgrade and isolated backout before releasing packages.
5. Keep interactive reverse-proxy authentication, SSH token exchange, machine credentials and unsupported clients closed. Require independent authorization, explicit resource scope and a withdrawal test before enabling any replacement.
