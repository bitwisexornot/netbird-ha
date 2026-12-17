<!-- CHANGELOG-4.2.0.md|docs/CHANGELOG-4.2.0.md|rev 4.2.0 -->
# NetBranch 4.2.0 changelog

December 17, 2026 · Linux amd64 · Source release

This release preserves the previously qualified production binaries and extends native guest qualification and reproducible lab procedures. Use a fresh site, matching components and an independently commissioned issuer. The program version remains 4.2.0. The source archive excludes installed binaries, credentials, operational databases and VM disks.

## Client package boundary

The SSH client now derives the Dashboard generation using only standard library framing and SHA-256. This removes a Management transport import from the client while retaining exactly the same representation. Six fixed vectors protect the encoding. The PostgreSQL map regression also uses more descriptive names for transaction-local join and FROM settings.

## Network and session recovery

- The client checks the signed policy after waiting for both the engine and lease locks. If a map or heartbeat expires in the queue, the client suspends traffic and rechecks the stream identity, sequence, digest, grant membership and user lifetime. It never acknowledges an uninstalled frame. Any fresh proof must stay within the original wall, monotonic and boot-time bounds.
- The Linux packet gate distinguishes a missed installation margin from an enforcement error. Recovery after delay requires successful suspension and a current replacement map. A changed mapping, earlier human cutoff or explicit denial closes the lease.
- Management propagates the request context into the account lookup. A temporary read failure remains distinguishable from an authoritative denial. An expired unsent offer can be reconsidered only if its exact reservation and unapplied status match.
- A relay read deadline applies to the selected peer. Shared transport writes cannot promise independent deadlines. The affected methods now report that limitation explicitly.

## Host access and Dashboard

The SSH server associates each remote forward with the transport that opened it. It tracks dynamically assigned ports, releases listeners on shutdown and returns a detached status snapshot. Dashboard retirement preserves unrelated CLI authority. The client omits signed upload destinations from diagnostic output.

The static Dashboard service uses systemd readiness notification. It validates the site binding and WebAssembly module, prepares identity and gzip responses, binds the loopback listener and loads the response settings before reporting ready. Start the edge only after the service and its first HTTP check succeed. The browser build emitted a noVNC top-level await compatibility warning. The release needs live Chromium and Firefox ESR desktop checks.

## Application delivery and credentials

A single durable claim governs dispatch to a pinned TLS recipient. The sender checks the recipient and receipt signer independently. If a reply is lost, the sender reads the original signed disposition under fresh authorization. A queue acknowledgment alone cannot establish a recipient effect. The application proxy also releases counters after the last request and checks selection and validity of the commissioned client certificate.

The gateway combines the operation reservation, proof submission and pending downstream work in one transaction. Indexed lookups and local query planning controls reduce repeated work. The installer validates reciprocal setup and machine duties. A machine eligibility record cannot by itself open a route. The unattended service flow remains disabled pending dedicated packet enforcement.

## Observability and reproducibility

The signed observer validates local inputs at startup, then performs a fresh bounded observation on each challenge. It distinguishes measured degradation, a verified empty scope and missing evidence. Only the fixed catalog digest is cached. Diagnostic timings remain separate from release responses.

The source includes the native credential caller under management/server/workload, the installation and scheduling guides under docs, and guest checks for initial Dashboard readiness and power-test marker retention. The preflight records the original marker commitment, boot identity, process and disk. A retry must demonstrate that the earlier attempt is settled and that the running guest and evidence still match.

## Measured results

| Debian 13 QEMU exercise | Result |
| --- | --- |
| RC.3 focused Go selection | 46 passed, zero skipped. The seven required nested checks are included. |
| Boot marker | Six checks passed without issuing a power command. |
| Signed static site | Start took 11.524 seconds. The first GET returned 200 in 54 ms. Both module encodings matched the independent build. No service restart occurred. |
| Native credential caller | The rebuilt executable matched the retained binary byte for byte. Four standalone smoke checks passed. No additional live timings were collected. |
| Retained native series | Ten boots, 90 complete actions, 20 control probes and ten reconciled lost replies. Complete action p95 was 1,575.512 ms. Issuer header p95 was 617.386 ms, with a 728.288 ms maximum against 2,000 ms. |
| Retained signed observer | Dedicated CPUs met 24 of 24 expectations. Shared CPUs met 23 of 24. One cold result was withheld. |

The first offline profile check stopped because the checker compared the role description against the wrong field. After correction the guest prepared 31 distinct overlays covering four network cases, 16 normal roles and 11 recovery roles. It refused 44 invalid cases and the input media remained unchanged. This check concerns offline disk and seed preparation only.

The initial RC.3 host manifest SHA-256 is `55f65620a71c92ba459a39e709170937fd0b5a325673da925077a04d227de78e`. See docs/QUALIFICATION.md in the source tree for the artifact identities and earlier results. Some regressions overlap between builds. Do not sum the historical and current counts.

## Final isolated qualification

The source release retains the prior production build and 103 distinct top-level native regression names without counting them a second time. The new tests use the pinned Go 1.26.10 compiler, host-built native testing executables with verified package paths, build tags and digests, and full-system synchronized Debian 13 guests. New functional suites cover Signal (12 top-level cases), Relay (16), bounded recovery (2), PostgreSQL sponsored recovery (1), Redis/Signal HA lease and mutual TLS (5), and observer startup dependencies (1). All 37 selected top-level and 12 explicitly required nested cases passed with zero skips; 36 of the top-level names are additional to the previous set of 103 (139 distinct recorded names across the two final functional selections). The previously measured sponsored authority case was strengthened from two pages to eight. Required nested refusal cases are checked explicitly. The full signed transcript used 4,096 pages containing 131,072 terminal records, rejected all 4,096 altered replies and 4,096 wrong paths, and measured only 336,064 bytes of sampled live heap increase in the separate streaming test. The sponsored recovery fixture resumed an immutable eight-page snapshot (256 records), resolving all 32 late subjects; temporary database objects and processes were removed. These are synthetic local fixtures, not independently commissioned field history.

The previously observed shared-CPU cold unavailability remains in the measured record. That response withheld its value. Dedicated scheduling met 24/24 expectations. The fresh exact native observer/reader reduced Signal-only cohort under shared masks passed 12/12 signed observations and 6/6 independent raw HTTP controls; the first signed response took 539.572 ms within the 750 ms reader limit. This reduced cohort omitted the independently commissioned Management authority workload and is not a repetition of the historical full shared schedule. Do not extend the observation budget or advertise general shared-host availability based only on successful bounded observations. The supported deployment requires adequate CPU headroom.

## External acceptance scope

The earlier enrolled-peer preflight observed twelve directed IPv4 and IPv6 paths, but it stopped before deliberate Management interruption. Full attended host access, live grant continuity and same-disk return require independently approved identities and commissioned targets. Actual machine routes and scoped enforcement, populated authoritative inspection sources, independently operated storage and full installed issuer history, physical fencing, custody and WAN provider failover require site owners and infrastructure not available in the sandbox. These are field acceptance observations, not grounds to weaken admission or retention controls. Unsupported duties remain disabled. No new Ubuntu runtime qualification is asserted.
