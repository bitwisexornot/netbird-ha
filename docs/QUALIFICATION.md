<!-- QUALIFICATION.md|docs/QUALIFICATION.md|rev 4.2.0 -->
# NetBranch 4.2.0 qualification

**Qualification candidate — not production approved.** The current release order requires host-built artifacts and full-system Debian Trixie QEMU testing. The earlier Ubuntu witness is not new release evidence. Production Go optimization and native -O2 were retained. The installed PostgreSQL package was Debian's standard 17.12-0+deb13u1. No container or Darwin runtime was involved. The laboratory has one physical host and uses CPU emulation; it cannot establish independent-site availability, hardware timing, or production key custody.

## Scope of this candidate

RC.3 contains the recovered work since RC.2. Its client rechecks a network update if the policy deadline passes while the engine or lease mutex is held. The client suspends traffic, validates the delayed map or heartbeat against the actual encrypted stream, and never acknowledges a frame it did not install. Only a current prior authorization can support a new proof. A shortened human deadline, a bad digest, an unrelated grant or a failed packet gate still ends authorization.

The Dashboard's systemd service now signals readiness after it verifies the site, prepares the identity and gzip representations, binds its loopback socket and loads response settings. The service manager supplies the notification channel. Operators still provide application configuration through protected files. The test controller now records the original boot marker independently of the current marker and refuses a retry after a changed boot, PID, disk identity or altered backup.

### Client dependency correction

The first PR check found an existing SSH client import of a Management transport package. The client now frames the same five fields locally using a big-endian 64-bit byte length for each and hashes the frame with the standard library. Six fixed vectors in the revocation test cover the deployment fixture, a published value, byte length, Unicode and ambiguous field boundaries. The database snapshot test uses clearer local names for its planner settings. Neither change alters an application permission or test assertion.

The table and guest observations below describe the first RC.3 build at Git tree `c8caf43bbe1c0b74db015563e386eb8517c54362`. Rebuild after the client import change and match the corresponding manifests in the release evidence before using any binary.

| Host artifact | SHA-256 |
| --- | --- |
| Manifest of 17 programs | `55f65620a71c92ba459a39e709170937fd0b5a325673da925077a04d227de78e` |
| Native client | `74f994dbaa873e16bd5c37a3f495084b951c97dcda1faabbf43d0de3ea1fdc9e` |
| Embedded proxy | `cda9e8343096a4c6b5b82a9873b2e11398cb94a01fdc39b72eab0773fea4fb53` |
| Signed Dashboard archive | `0b9037f22f7e02bf291178d44c3d74df62c5394e96c7e7da5f03a6d32adaabbb` |
| Independently built and embedded WebAssembly module | `75a37f9872249c0a1c19358f10eace99a0c2700d53d254a7552792f22669d6ab` |

Only the native client and proxy needed relinking after the queued-frame change. The other 15 programs kept their verified digests. A fresh independent build produced the same private client test executable as the ten measured starts. The official browser build exported 44 HTML pages, passed TypeScript compilation and matched the independent module byte for byte. Webpack reported a noVNC top-level await compatibility warning. Check real desktop sessions in both supported browsers before production deployment.

## RC.3 guest verification on December 17, 2026

The Debian 13 regression guest G used the isolated clock guest Z. The controller checked PostgreSQL 17.12, synchronized time and the manifest of the four transferred test programs. The manifest SHA-256 was `bbc5746fab361410d2648847b50d5cc498e01fa3cf8573ac60568875dfee84e8`. Each program ran in separate mount and network namespaces with only loopback. All 46 selected top-level tests passed with zero skips. The seven required nested cases are included in those totals.

| Selection | Passed | What the guest verified |
| --- | ---: | --- |
| Encrypted stream | 5 | A queued map and heartbeat cannot advance the stream. A changed map digest or grant list stops recovery. |
| Lease and client | 19 | Proof windows, clock bounds, startup, concurrent changes, renewal and upload URL validation |
| Kernel packet gate | 1 | Loopback traffic stopped after queued map or heartbeat expiry. A shortened human deadline remained terminal. |
| Embedded proxy | 5 | Request retirement, client count and missing or unknown identity handling |
| SSH server | 16 | Two-destination retirement, revocation, forwarding ownership, shutdown and access restrictions |

Six additional [marker tests](../tests/integration/qemu/test_cut_marker.py) passed. They checked same-process reconciliation, changed guest or media, invalid identities, a changed current marker, missing or modified prior evidence and indirection. The tests used temporary files and issued no power command.

The [static Dashboard check](../tests/integration/guest/dashboard_ready.py) verified the signed installation. The service start job took 11,524 ms. An immediate GET returned HTTP 200 in 54 ms. The same service invocation stayed active with zero restarts. Runtime script integrity and the SSH and VNC pages passed. Retired routes returned 404. Both identity and gzip responses decoded to 60,064,991 bytes and matched the independent module above. Live browser admission and withdrawal still need an enrolled site.

The initial credential smoke check could not execute from a restricted temporary mount. After correcting the test staging, G verified the exact executable, found `TestLiveCredential` and passed four smoke checks covering challenge expiry, the recipient envelope, distinct approvals and cancellation binding. The combined five-program test manifest has SHA-256 `d64c9b5560b0c717217336483b73b1193fd679b4fc450f9e4442e23178c3dc9d`. No new live lifecycle ran. The ten retained measurements below remain the only accepted native timing series. The earlier 38-test recovery set overlaps the new selection and must be reported separately.

The first offline profile check stopped because the checker compared the role description against the wrong field. After correction the guest prepared 31 distinct overlays covering four network cases, 16 normal roles and 11 recovery roles. It refused 44 invalid cases and the input media remained unchanged. This check concerns offline disk and seed preparation only.

See the [candidate changelog](CHANGELOG-4.2.0.md) for release limits.

## Recovered installation and interruption

The first recovery build used manifest `3195b79d88482684e4bdbb1225cbc368f665e19560a68914dee8188bf0a54887`. The signed static site was `a35293412512dee9cfc6cc986fdcfd9e514d1dae11d20274bb5218ef383585f5`. Both fresh replica installations passed their executable checks. The dedicated observer met 24 of 24 expectations on isolated CPUs and 23 of 24 when sharing CPUs. The missed observation was withheld. The first network preflight recorded three connected peers and twelve directed IPv4 and IPv6 paths. During the temporary group operation, a target lost connectivity to Management or Signal at the status check. All three peers subsequently reported two active links. The group was removed and the Dashboard generation retired at cursor 24.

The next attempt stopped when the controller compared its original saved boot marker with the newly prepared marker. No power loss was initiated. A fresh start needs new authority and a new measurement series. Use the [preflight procedure](qemu-native.md) to preserve the original marker and establish continuity across a reconciled retry. Never transfer an earlier result to the new outage test.

## Changes under qualification

The current build adds the following controls to the fresh-site installation. Deployment still requires the acceptance checks below. A successful local check alone grants no production authority.

- **Peer and shell lifetimes.** A remote SSH forward belongs to the authenticated transport that opened it. Dynamic port assignments are indexed by the port the client actually receives. A second session cannot cancel the first session's listener. Channel close updates connection counts and status returns a detached, sorted view. Client diagnostic output omits the signed bundle destination. A relay read deadline applies to that peer alone. Closing the peer clears the timer. The multiplexed write and combined deadline methods return `os.ErrNoDeadline` because one peer cannot set the shared writer's socket deadline.
- **Application delivery.** A fixed-address TLS 1.3 delivery client authenticates the application recipient separately from the gateway and receipt keys. It takes a single durable claim, issues one command and verifies the response against the original commitment. If the response is lost, use `Sender.Reconcile` with newly checked read authority. Do not dispatch the command again. The recipient revalidates the authenticated chain through the response deadline. The general proxy also removes the per-backend request counter on the last release and ignores repeated releases.
- **Enrollment.** A linked setup and machine site requires reciprocal reviewed duties on each arm for a single account. A personal credential is commissioned separately. The installer validates the signed site through the pinned gateway executable. Gateway startup checks its actual writer and allowed actions. Its dedicated owner session has a bounded idle lifetime. A positive review does not authorize network traffic. The private duties remain off by default.
- **Operations.** Signal observations use fresh, bounded TLS and strict response framing. The observer accounts for time from acceptance to completion and withholds late or inconsistent results. A missing authorized source cannot be interpreted as an empty network. The optional diagnostic build reports timing separately from the release binary. The client certificate path bounds disclosure by the currently verified chain.

## Initial build and installation

The first network installation used the 17-program manifest with SHA-256 `0639f39731445dcc4c292481578a9c5cdd386eab493b2a9b567240a15940bc9c`. The signed Dashboard archive has SHA-256 `88b4377e3ccbf019c604e3c4ba696657a5fbbaeee1e65e672d5c92d8b73eb8d3`. The independently built and embedded browser module matched `0bfc96da85343116627f37a0471a48e43273124f71f5cc805b8e661a9d8d1848`. Installation and interactive browser qualification have separate acceptance criteria.

The gateway combines durable reservation, proof submission and outbox preparation in one statement. Separate indexed checks protect the operation and pending state. Short transactions disable JIT and use generic plans locally. The writer still requires ownership at each effect boundary. Test request pools are isolated from the dedicated reader and owner sessions. The production and test callers use the same native action implementation.

## Installed Management and planner checks

The last guest regression passed 22 top-level checks. The control set included nine map reads, one controller, three supervisors, two startup cases, two reconnect proofs and three PostgreSQL authority tests. The two additional tests checked the private Management integration and observation queries, including savepoint cleanup after a failed query, read-only scope, planner setting restoration and cancellation during a stalled read.

An empty commissioned account previously produced an unavailable lease observation even when its stream was current. Default PostgreSQL planning alone required 916.947 and 606.862 ms in two measurements against a 500 ms read budget. The read now limits join enumeration inside the transaction using the same planner helper as authority checks. The query and all authorization conditions remain unchanged. The installed standalone and Combined processes returned current, active=0 and expiresAt=0 at database defaults. Complete caller round trips were 462.82 and 471.73 ms. The round trip includes more work than the SQL interval.

Each arm also served peer, group, route and policy reads, pending count, issuer sync and withdrawal status. A separately built caller matched the projected group result against PostgreSQL. Eight absent inspection sources correctly yielded no values. These are controlled, newly commissioned processes under one guest operating system. Empty inventory checks do not prove pagination with a populated tenant or the availability of a missing external source.

## Ten independent native client starts

The [guest runbook](qemu-lab.md) describes the installation and memory, CPU and disk settings. The series used ten different Debian 13 boots of the same retained disk. Each start used fresh isolated PostgreSQL instances, approvals and duty keys. The [procedure](../management/server/workload/README.md) requires a journal commitment outside the test guest and reconciliation against every recorded decision. The caller SHA-256 was `d36034ff43f935affc806afd589a34d86c94e79a3d88102ddf962439ea281742`. The complete issuer, gateway and client ran on one emulated host, with a separate guest for time. This measures the scoped private client API. WAN delay, packet routing, desktop and general tunnel setup require their own measurements.

All ten starts passed. Each had nine native actions, two fault controls and one reply deliberately lost after the issuer commit. Every authorized action included real mTLS challenge and submission, checks before effect and disclosure, spent-challenge refusal and a separate historical status lookup. No reader, gateway or authority deadline changed. There were 101 durable decisions across 120 unique identifiers. Nine terminated checkouts and ten revoked executors returned explicit unavailability with no decision. One terminated checkout completed through an independently reestablished connection. Every lost reply resolved by signed history without dispatching again. The 503 controls do not contribute to positive header percentiles.

| Measured interval, ms | Count | Median | p95 | Maximum |
| --- | ---: | ---: | ---: | ---: |
| Native action including proof and validation | 90 | 1201.147 | 1575.512 | 1930.516 |
| First use of personal credential | 10 | 1267.256 | 1622.260 | 1622.260 |
| Warm use | 10 | 948.650 | 1183.671 | 1183.671 |
| Local action write to first byte | 90 | 1060.867 | 1348.811 | 1754.182 |
| Issuer request write to complete decision headers | 90 | 378.089 | 617.386 | 728.288 |
| Verified issuer exchange | 90 | 434.490 | 680.237 | 866.546 |
| Historical status | 90 | 154.291 | 221.337 | 292.032 |

Nearest ranks are used. With these denominators the 99th percentile equals the maximum. Issuer headers retained at least 1271.712 ms of the 2000 ms allowance. The local first byte is an intermediate observation within a separate 4000 ms client header limit. Do not add overlapping intervals or include readback in the action time. The slowest lifecycle took 185.321 seconds excluding startup. Earlier scripted observations and development trials used different builds or settings and are excluded.

## Earlier regression and integration controls

The following observations belong to the predecessor build. They provide comparison values. The current manifest and native timing results above supersede earlier artifact and latency references.

| Boundary | Observed result |
| --- | --- |
| Kernel and host authorizer | 121 top-level compiled component tests across eleven suites. Real WireGuard, nftables and separate IPv4/IPv6 deadline checks; after a grant writer disappears, traffic is withheld at the deadline while an unrelated peer remains authorized. Real nonroot SSH commands on two listening endpoints, scoped retirement, sibling-generation access, invalid identities and audience refusals. |
| Dashboard guard | Nine additional compiled tests, including real TLS and a single validated operation reference on the attended sign-in route. Signed static export and host-compiled browser client; normal host paths served; withdrawn callbacks and browser RDP remain refused. |
| Resource transactions | Two real TLS test owners use independent keys and PostgreSQL databases. Durable application operation, duplicate suppression, interrupted output and historical signed receipt, exact bounded output, malformed framing and epoch/trust refusals. Nonwaiting transaction locks refuse contention rather than exceeding the protected deadline. This is a controlled issuer/application fixture, not commissioning of a third-party application. |
| Recovery | A live authenticated sender and consumer in separate guests applied 4,096 signed pages and 131,072 records; 32 subjects resolved late and 131,037 terminal fences retained. 4,136 durable signed envelopes checked. Partial reply and lost ACK, selectively restored tables and conflicting histories refused; full replay took approximately 43 minutes under emulation. The high-volume producer is a generated signed fixture, not a populated external directory. |
| Protected label action | Actual two peer-authenticated database roles with distinct local ledgers raced and committed one effect; original receipt read on the other arm, separate inverse approved, withdrawn and lock-delayed execution refused; direct SQL update refused. |
| MCP | Actual scoped PostgreSQL views and provider tests, TLS-bound observer refusal, full and restricted native SDK maintenance plans against populated fixture, complete pagination including 53 peers, verified negative vs stale/unavailable. Missing, ambiguous, and late observation withheld. |
| Site front and publisher | Actual TCP/TLS service front cutoff at protected expiry and withdrawal; no unauthenticated connection to the backend; signed actual Management inventory, 64 sites in one account and a separate 65th in another, with eight negative controls. |
| Earlier installer | Both management-arm installers ran in Debian. Authority/reader loss prevented activation; same prepared binary set recovered when readiness returned. Both arms held the same management signing key and distinct service identities. Actual independent Relay paths exchanged bidirectional payloads; TLS database sessions observed. |
| Previous binary set | All 17 host-built production programs verified against latest manifest SHA-256 `41d790917735de1d64b1e9c5628b1e4f60e5724020bdb24748fb45d013119bde`. The final official signed export contains 44 pages and the same browser client independently compiled from the pinned tree; runtime browser admission is a separate gate. |
| Native session confirmation | Exact compiled client and Management tests separated authoritative terminal denial from unavailable or pending peer observation. The kernel gate closes on terminal/malformed state, an interrupted acknowledgement requires a fresh map and never silently extends the previous horizon, and a nominal success after the response deadline is refused. Actual PostgreSQL and gRPC regressions ran in full-system guests. |
| Credential timing | Measured warm sample n=1,000 with no late or censored headers. Warm p50/p95/p99/max 127.294/346.332/469.083/1057.717 ms under TCG. The separately measured lifecycle phases had n=10 each; these are not 1,000 independent cold, reconnect, replacement, expiry or hard-loss observations. No extension to the existing two-second consumer header and four-second writer limits. |
| Actual role hot-path correction | The live database role exposed an expired peer's negative read timing out against the 1.5s budget. Exact indexed negative53.8ms and CLI projection233.2ms; branch-specific browser projection tuned174.2ms and fallback191.7ms; existing host-rule query1675.7ms timeout→124.0ms. Scoped transaction-local planner settings only; unchanged authorization predicates and deadline. Final compiled PostgreSQL role and host tests passed11.45s and5.91s, including terminal/current, unknown/pending, browser policy and caller settings restoration. |


## Previous installed failover trial

An earlier actual primary guest hard cut showed the surviving TLS Management key in 710 ms, bidirectional Relay traffic in 780 ms, and Signal owner takeover in 3.172 s. Same-medium reboot restored all three transport services. This transport result is not a pre-existing native overlay availability guarantee.

A later actual pre-existing native-primary hard cut stopped the CLI authority reader after eleven systemd restarts, although its issuer remained healthy and the Dashboard reader remained current. All three enrolled Linux peers failed closed. After verified retained-state recovery without resetting an authorization floor, restarting the identical prior reader, and rebooting the same primary disk, a manual proof-only reconnect restored each peer without new credentials. Four bidirectional IPv4/IPv6 relayed successful-packet intervals were 465.700, 466.162, 467.546 and 467.603 s. This was **not** automatic failover acceptance. Earlier intermittent data-plane gaps also occurred before the cut. No concurrent authenticated write was measured at that cut.

The corrected source bounds the exact read-only network map transaction, queue wait and publication; uses transaction-local planner controls and an account-specific materialized canonical peer/member view; refuses a late or failed commit; and limits placed sweep to normal CLI peers. The supervised issuer reader repeats only transient unavailable outcomes, using the original integrity, floor, lock and cycle checks, with terminal stop otherwise. A single five-second startup deadline covers database connection, durability and lock acquisition, retiring an uncertain physical connection. Native proof-only recovery no longer stops after a fixed three transient failures, but may operate only inside the original wall/monotone/boottime lease and never grants packets without an accepted current map.

The exact official signed dashboard build (46 static export entries, 44 HTML documents) verified signature and integrity; archive SHA-256 `5a92131d81f11f58442d4aa1a2e90b0d9721f19e2037f04bdbf6372725f655c7` and independently built/embedded Wasm SHA-256 `422fdedbc70f36a7806ec682a3e500818f707e2408246a4063fd88e102334553`. This does not replace live browser SSH/VNC admission and revocation testing.

The preceding observations apply to that earlier build. See the current recovery results below for the installed scopes and remaining gates.

## Earlier database session recovery correction

A real narrow database path fault closed the CLI currentness after 12.62 seconds and left the Dashboard scope current with zero supervisor restarts. However, after 21 seconds of interruption the original database session still held an idle server-side advisory lock despite the absence of a client socket. Recovery did not complete in the initial 30-second check. Exactly targeted disposable-guest operator cleanup of the separately verified orphan recovered the same reader process in approximately 12 seconds, without modifying the floor or unaffected Dashboard scope. This prior result was manual recovery, not automatic acceptance.

The subsequent correction configures and separately verifies the dedicated PostgreSQL connection's session idle and idle-in-transaction timeouts at no more than 15 and 45 seconds before lock acquisition; preserves stricter existing settings; retires the physical connection after confirmed or failed release; and performs a nonmutating same-session check after refused entitlement calls. These settings act on idle sessions, not active queries or signed authorization lifetimes; they are not applied globally. No automatic lock stealing or termination of another backend.

All 17 earlier programs were verified against the preceding manifest. The earlier compiled Debian Trixie G regressions: **20/20 expected top-level passes, no skips** (nine map, controller, three supervisor, two proof, three actual PostgreSQL authority, deterministic and actual PostgreSQL startup). An independent actual PostgreSQL observer obtained the idle owner's advisory lock after 15.058 seconds, stricter idle-in-transaction after 3.078 seconds, an active three-second query succeeded under the stricter two-second session idle limit and the observer's settings remained unchanged. The concurrent host issuance regression took 5.18 seconds. The actual installed same-process reader fault recovery and other outstanding installed integration scope are reported separately.

That installed retained-site test subsequently passed. A narrowly scoped 20-second TCP-reset fault targeted the CLI reader's database connection only. Its original PostgreSQL advisory-owner backend disappeared automatically by the first sample (2.74 seconds), CLI currentness was closed by 7.80 seconds and remained closed during the fault, while the Dashboard reader and its original backend remained current throughout. After removal, a new CLI PostgreSQL backend established exact retained cursor 28/28/28 in 13.85 seconds, under the same original supervised service PID and zero restarts, without manual termination or resetting state; all 14 protected floor/configuration/DSN/key digests remained identical. The unaffected Dashboard scope remained 15/15/15. The exact compiled real-runtime-role PostgreSQL map snapshot also passed in 3.02 seconds (two groups, no unexpired live peers in that particular snapshot). This closes the scoped installed reader orphan/recovery defect and does not qualify the pre-existing native data-plane primary-cut test.

## Current dedicated reader interruption

The current installed reader ran through a CLI-only database interruption lasting 23.362 seconds. The old backend was absent at the first observation, 2.99 seconds after injection. The last sampled current CLI state occurred at 11.92 seconds and the first unavailable state at 16.07 seconds. No more precise cutoff can be inferred from these samples. Dashboard remained current with the same backend. A new CLI database connection recovered currentness in about ten seconds after restoration, under the original supervised process with zero restarts. The CLI positions agreed at 28 and Dashboard at 15. All 14 protected files retained their original digests.

## Current resource transport

The resource transport correction relinked the proxy and the resource status tool. The test guest verified both installed binaries and ran the compiled resource suite against PostgreSQL 17.12. Twelve tests passed without skips. A valid mutual handshake was followed by a connection to the same pinned server without a request for client authentication. That second call stopped at reservation, before dispatch or an HTTP request. The suite also checked issuer lifetime, bounded release, shared epoch, framing and signed application status. A separate two-origin regression used real TLS and independent databases. Neither component test establishes a routed application deployment.

## First two-replica installation and signed health observations

The native installer checked, prepared and activated both service guests. Each ran Management, Signal and Relay with zero observed restarts. Both used the same Management key and distinct site identities. Each arm had seven observed TLS 1.3 PostgreSQL connections. The signed Dashboard installation on the operator guest served the SSH and VNC pages. Browser RDP, identity discovery and the old authentication callback paths returned 404.

The observer now reads the protected role, validates its signing capability and prepares the fixed Signal inputs at service start. Startup makes no network request. Every challenge rechecks the role, trust files and current endpoint states. No availability result is cached. The disconnected startup regression passed in 0.24 seconds.

| Quiet Signal configuration | Expected outcomes | Observed | First request |
| --- | ---: | ---: | --- |
| Before preparation change | 36 | 34 | Two cold operations withheld |
| Revised, shared scheduling | 24 | 23 | One release build missed the cutoff |
| Revised, dedicated scheduling | 24 | 24 | Diagnostic and release both current |

Each revised window covered a new process, repeated and parallel calls, pin mismatch, signed degradation of one arm, restoration and shutdown. With dedicated [CPU assignments](qemu-lab.md#reproduce-the-observer-scheduling-comparison), the diagnostic pair took 245.263 ms within 400 ms. Publisher and reader took 301.757 and 395.060 ms within 500 and 750 ms respectively. The first release reader took 394.924 ms. These intervals overlap. The shared-scheduling miss remains a failed availability observation. No data was released for that request. This small sample cannot justify increasing a deadline.

The separate certificate inventory passed all 12 cases plus 12 unrelated-account refusals. Cold retrieval took 140.598 ms. The frozen service returned no values and the caller observed refusal at 754.804 ms including scheduling after the cutoff. The two live observations used local enrolled duties. They do not replace the independent operation sources required for Management readiness, gateway drain, resource policy and audit continuity.

## Network preflight and recovery build

The first network trial measured ten consecutive replies per direction on 12 IPv4 and IPv6 paths, including relayed and direct traffic. A second enrolled tenant had no foreign kernel peers and passed 14 negative path checks. A group read during the first Dashboard preflight returned 401. A separate approved preflight created a temporary group and stopped before the cut when the destination clients lost readiness. One client showed NeedsLogin after a 5.442-second sync. A manual connection with no credential input recovered its original generation with no new CLI receipt. That was assisted recovery. The temporary group and Dashboard grant were removed. The operator VM then exited unexpectedly before the planned power cut. No cause was established for either event.

The revised build separates a transient account lookup from an authoritative denial. Only an exact, unacknowledged, expired reservation qualifies for transient handling after a failed map replacement. Late managed frames must still have the correct identity, digest, sequence, grant membership and original user lifetime. The kernel gate stays closed after loss of the 250 ms installation margin. Only successful suspension under an otherwise valid grant can initiate bounded proof recovery. The replacement requires a current map. An enforcement error stays terminal.

The revised 17-program manifest is `3195b79d88482684e4bdbb1225cbc368f665e19560a68914dee8188bf0a54887`. The rebuilt signed Dashboard is `a35293412512dee9cfc6cc986fdcfd9e514d1dae11d20274bb5218ef383585f5`. The embedded module matches the independent Wasm build `a512219bce6c0434c0cb1d5d2de2dada0ba55a301ca7bc5a820bf7dd708757c0`. The native credential caller rebuilt byte-identically. The ten timing runs remain tied to that executable. See the [reduced memory runbook](qemu-lab.md#reduced-memory-profile-for-the-recovery-trial) for the second layout.

## Earlier recovery build checks

The Trixie regression guest verified the host-built tests against the transfer manifest. A run counted only when the expected top-level names appeared, the executable returned success and no test was skipped. The independent kernel check used a new network namespace. The Management check used disposable PostgreSQL and Redis instances.

| Area | Passed |
| --- | ---: |
| Account read during reconnect and replay | 1 |
| Encrypted stream, late frames, receipt and refusal handling | 4 |
| Native proof, lease deadlines, clocks, cancellation and map installation | 18 |
| Controller and replica selection | 10 |
| Live PostgreSQL generation, sweep, extension and host operations | 3 |
| Independently expiring kernel peers | 1 |
| MCP Management | 1 |
| Total | 38 |

The kernel test observed the permitted peer before cutoff, rejection after consuming the installation margin, and terminal handling of a changed WireGuard mapping. The PostgreSQL test waited for a real unsent offer to expire and checked that its exact identity, unapplied status and challenge remained intact. A modified expired challenge was refused. These tests did not identify which failure caused the earlier operator-assisted reconnect. The later queued-frame check addresses an additional delay while the engine or lease lock is held. Automatic recovery during an installed outage requires its own observation.
