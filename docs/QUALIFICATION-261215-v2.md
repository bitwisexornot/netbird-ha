<!-- QUALIFICATION-261215-v2.md|docs/QUALIFICATION-261215-v2.md|rev 2.0.0 -->

# NetBird HA 2.0.0 engineering acceptance

The source and unsigned binaries are engineering artifacts. Public and unattended deployment remain unapproved. Use the [guest record](../tests/integration/guest/v2-evidence.md), [redacted job ledger](../tests/integration/guest/v2-matrix.jsonl), [upgrade procedure](ISSUER_STATE.md) and the per-service guides together. No result from the previous release has been carried forward as a passing test.

## What the tests establish

The test environment was one Debian 13.8 amd64 QEMU guest with kernel 6.12.121 and PostgreSQL 17.12 from Debian package `17.12-0+deb13u1`. Both application database roles used verified TLS 1.3. Host activity was limited to source preparation, compilation, packaging and inspection. Runtime tests ran inside the guest. Live interoperability used synthetic keys, roles, source data, names and isolated networks. The independently administered service and its private test harness are excluded from this repository.

The public ledger records 101 selected jobs including retries, 74 passing, 23 failing and four interrupted or unverified. Counts include repeated cases and different artifacts. They are not a percentage of functional coverage. Earlier failures include an owner suspension that correctly invalidated a stale approval, commissioning and database fixture defects, mismatched protocol commitments, port collisions and guest resource exhaustion. Preserve failures when replaying the campaign. Successful later builds do not retroactively change these entries. The browser campaign and additional database tests resumed after guest interruption. The linked ledger records skips separately from exit status. The separate private integration results below have a different scope.

| Boundary | Observed in QEMU | Limits |
| --- | --- | --- |
| Base and installation | The early compatible build produced 63 successful records with 33 peer observations. Browser and service package pins, deployment profiles, artifact substitutions and unit preparation received separate checks. | No claim of a clean dual-host installation of all final optional services. |
| Migration | Empty site and populated clone, refused unsigned and stale apply, accepted fresh approval, upgrade, replay refusal, status, protected audit page and last-owner controls. HA transition preserved the Redis identity. | Synthetic reviewers in one guest. External custody, simultaneous host fencing and disaster restore still require a site exercise. |
| Public login | JWT clock, publication, rotation, denial, binding, group and receipt checks. Chromium and Firefox exercised keyboard MFA, API requests, token handling, separate tabs and logout. | Synthetic issuer and browsers. Production federation and multi-replica budgets unverified. |
| Signed state | Independent private service and a restricted Go reader applied and acknowledged five events. One current generation, one retired generation, a complete empty entitlement, snapshot recovery, a subsequent poll and disabled service refusal were observed. | Separate fixture database. Local tests also exercised directory mapping, scope isolation, acknowledgment loss and rollback floors. No single run spanned a real directory, portal, replicas and both endpoints. |
| Local enforcement | In-transaction authorization before and after a protected operation, response guards, expiry and withdrawal. Real WireGuard packet pairs in both directions demonstrated initial denial, expiry after writer exit, withdrawal and independent traffic. | An earlier compatible Management stream closed in 3,407 ms. This sample does not measure distributed withdrawal or packet latency. The Linux timed gate is per interface. |
| Optional credentials | Four operations committed once through independent private TLS listeners and rejected duplicates. The paired exercise took 7.37 seconds in total. Additional tests covered private roles, key-family races, placement and a signed-pair review. | The live exercise seeded downstream authority state. It did not grant a machine a routed tunnel. The gated personal-token operation reads one peer status. |
| Private API | The third party vendor verified the signed 29-field Go proof. Separate tests covered duplicate dispatch, listener withdrawal, kernel interface binding, TLS backend pinning, response and request changes. | No fully installed, independently administered two-resource end-to-end trial. No general browser broker. |
| Placement | Verified exact bytes and signer separation. The local observer advanced from disabled to active to disabled, produced fresh witnesses and detected listener loss. | Synthetic allocation, one guest and no independent field observer. |
| Platforms | Linux client and server tools compiled. Windows amd64 client cross-compiled. The Android patch applied to the pinned baseline and five generated binding hashes matched. | No Windows execution or Android build, signing or device testing. |
| Audit | Transactional receipt and migration records, local sequence export and refusal tests. | No external custody receipt or capacity qualification. |

## Release decisions

Keep fresh interactive approval for CLI renewal. Keep old setup, personal-token and service-user paths closed. An activated private family has no implicit rights on any other endpoint. The [resource listener](../proxy/README.md) requires a supervised resident Linux peer with its own lease and backend protection. Keep SSH, RDP, VNC and generic browser proxy access closed. Keep machine traffic disabled until the packet plane can enforce an independently issued short grant and withdrawal at both ends.

Before field commissioning, prove the actual two-host failover and restore policy, independently governed key and stream floors, nonempty directory changes, loss of each actor, native device enforcement, application outcomes after ambiguous commit, route and listener ownership, full offline deployment and capacity under sustained load. Verify the exact release hashes with independent operators. A service's help output, a successful compilation or a test of one component cannot establish those outcomes.

## Follow-up checks during archive review

These additional checks ran in the same Trixie guest after the original ledger closed. They cover specific changes to the engineering build. The table records the test executable hashes. The product executables have separate checksums.

| Guest check | Passed top-level tests | SHA-256 |
| --- | ---: | --- |
| Service UID 65534 and administrative policy ownership | 2 | `5a4f0a953ef194a5d8bb7a1b470b113134f59b740eb66cd68316eaa602b5f9d1` |
| Managed map markers and lease bounds | 5 | `565c5128f44626f3326af2584ea712bdd465f5be986e903265251c40d9700c59` |
| Sync supersession, idle and blocked streams | 10 | `b1b2c2d82acdade9daa59860ee9e2e518282d8cd239e308d31c15467ad8bf27c` |
| Backend TLS, operation header, response flush and device | 3 | `9d577a213c3546ca51cf493d54ff01f48b80382dfc73fd3321a7ea0294dde8e5` |
| Generation, database readiness and 77 to 78 map serial refusal | 1 | `aadb610e736ce5dc312d09d52359ddece8c7dcdc0e6b96853918836c0949dd7b` |

Service key and policy tests used different UIDs. The proxy test used a deadline-capable recorder and a real loopback TLS backend. It establishes header handling and a successful flush, with slow-client transport behavior still to measure. Serial refusal covers a changed network generation on the writer. Independent endpoint receipts and per-peer kernel rules are outstanding. The full private enrollment fixture supplied a mapped sponsor. With no preceding human CLI use, sponsor availability and a withdrawal arriving before local enrollment require coordinated producer and reader changes.
