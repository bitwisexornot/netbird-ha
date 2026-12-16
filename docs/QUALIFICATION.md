<!-- QUALIFICATION.md|docs/QUALIFICATION.md|rev 4.1.0 -->
# Qualification scope for NetBranch 4.1.0

These results apply to specific Linux paths in an isolated multi-guest QEMU lab on December 16, 2026. A successful service start does not establish an authorized data path. The public source distribution excludes private signing material, topology secrets, issuer sources, installer payloads and raw traffic.

## What ran

The build host produced Linux executables with the normal Go optimizer and `-O2` for native code. Guest tests used installed configuration and compiled test executables. The lab used Debian 13, PostgreSQL 17.12, TLS-protected Redis, an external enrolled issuer and separate service accounts. The browser used a signed static export behind the native portal gateway and Traefik. No service shared the host's network namespace.

| Boundary | Observed scope |
| --- | --- |
| Deployment | Fresh signed plan, three approvals, apply, original status, separate event storage, scoped database roles and protected-file validation. A service-owned deployment was refused. Use `root` ownership, the Management group and mode `0640` for that public profile. |
| Issuer | Strict signed keys, single Dashboard audience for host access, peer-bound CLI admission, current host grant, Dashboard retirement, subject mismatch and cross-tenant denial. |
| SSH and VNC | Compiled authentication, host authorization, session removal, listener configuration and Noise session approval cases. Component tests do not establish desktop delivery or a completed browser shell. |
| Gateway | Operation ID, PostgreSQL reservation and effect records, key retirement, bounded HTTP body, mutual TLS, outbox delivery and signed receipt handling. |
| Workloads | Independent device proof, status without a second effect, machine connect, one accepted concurrent setup redemption, scoped cancellation and refusal after cancellation. These cases do not authorize general mesh access. |
| Private management | Receiver ordering, persistent withdrawals, missing-source refusal, tool scope, protocol shape, deadline checks and the PostgreSQL administrator action. |
| Public edge | Signed-site verification, allowed host routes, refused callbacks, pinned client asset, guard and TLS routing checks. |
| Signal | Authenticated cross-node sends required peer receipt. Service readiness returned 204 on each arm before the cut and after rejoin. |

## Power loss and rejoin

A and B used different Signal instance IDs with a common Redis namespace. A third guest maintained signed clients and observed the owner records. The database, Redis, the observation process and B remained up when the lab killed the QEMU process for A. The witness checked the following sequence.

1. The connection to A ended. B remained healthy. Delivery to the dead owner was refused.
2. A signed client registered on B. B took ownership 14.41 seconds after the cut, including the time to deliver the external marker. A second, unclaimed owner was absent by 14.45 seconds. The configured lease was 15 seconds.
3. After takeover, the surviving and re-registered B clients acknowledged and decrypted messages in both directions, in 126 and 68 ms.
4. A restarted with its original disk and a different boot ID. A new client on A exchanged frames with a retained client on B in 305 and 190 ms. B kept both existing registrations, the stale record stayed absent and the original B connection still delivered in 29 ms.
5. A hosted the only Relay. Its HTTP readiness endpoint was unavailable during the outage and returned 200 after boot. A second independent Relay is required for continuity on relay-only routes.

A second process kill at 19:05:30.923 UTC targeted A while both Management services were online. A third guest made a TLS 1.3 gRPC `GetServerKey` call on B at 19:05:35.107 guest UTC. A was unreachable. B completed the call in 922 ms with the same key as before the cut. A booted from the same disk starting at 19:05:47 UTC. Its first Management start failed during dependency initialization. The enabled systemd unit retried after eight seconds and recovered without intervention. At 19:08:02 and 19:08:05 guest UTC the two endpoints returned the original key. Guest and supervisor clocks differ. These are observation times, not bounds on downtime. A matching key read does not prove successful writes during a partition.

The repeated installer checks used a new root while preserving external database state. A later build reduced the idle Management sweep cost and a second independent Relay was provisioned after these cuts. Do not attribute a pre-change recovery measurement to the later topology.

The drills supply no measurement of a PostgreSQL writer promotion, an uninterrupted WireGuard flow, a policy deadline during physical suspend or a complete application recovery time. Do not derive an availability objective from one run.

## Endpoint observations

On a Debian guest the real WireGuard and nftables path passed traffic before withdrawal and denied both directions after it. An unrelated peer continued exchanging packets. After the issuing process exited, the kernel still closed the gate. On one shared interface, distinct IPv4 and IPv6 policies expired separately and the wrong key/address pairing was refused. In another guest, the Linux desktop backend created an unprivileged Xvfb session, captured a 640 × 480 frame and removed the desktop authorization file at shutdown.

Scoped SSH tests used signed Dashboard tokens and a controlled TLS publisher. A valid generation opened a session and its withdrawal ended the session. Incorrect credentials, an SSH private key and missing authentication failed. Noise, VNC approval and key revocation were checked separately. A live database test checked the host publication from an initially empty account through grant, removal and repeat cleanup. Retirement changed the network serial once. A real directory, separate operator and end-to-end browser session remain separate acceptance requirements.

## Credential timing and database checks

Debian 13.8 with PostgreSQL 17.12 ran a controlled issuer regression. Six process starts produced 30 distinct personal-token decisions, 30 refused replays and 30 signed historical lookups. Each exchange opened a new mutually authenticated connection. The role was revoked while its database connection was warm. The next request was refused and a new one succeeded after reauthorization.

All 90 measured headers arrived before two seconds. Median time was 125.263 ms, p95 was 570.900 ms and the maximum was 871.103 ms. The longest full observation including TLS and verification was 939.722 ms. These measurements used a single isolated guest, four virtual CPUs and a 512 MiB QEMU translation cache. Earlier runs under contention or with a smaller translation cache missed deadlines. The successful run does not establish capacity during failover or with a production queue.

The transport starts its two-second header deadline after the request write. Dial and TLS limits are separate. Earlier parent cancellation still wins. Keep the signed authorization, proof, terminal status and final output checks independent of the benchmark. Measure high-percentile latency at the installed site before proposing a different limit. A timeout after dispatch requires historical readback, never an automatic replay.

In a separate guest the restricted epoch reader used direct PostgreSQL 17 TLS negotiation with a single parameterized round trip. Tests covered the shared key epoch, application outcome, durable application delivery, signed reviewer custody, database role separation, concurrent peer claims and credential readiness. An offline epoch check cannot authorize a live request.

The host-built Go consumer then ran with a previously empty reader. Three sponsors were current with no human login mapping or generation. Setup redemption, machine enrollment, machine connection and personal access each committed with a refused replay. The fifth approval reply was discarded deliberately. Signed history reconciled it without local authorization or a second effect. The guest checked exactly five decisions in the writer. This test uses a controlled device fixture. It does not approve a production secret, a general mesh for machines or the public setup-key login.

## Repeat with two Relays

The two signed deployment readers recovered their retained cursors and later applied a live Dashboard sign-in and logout. Both candidate installations reported Signal, Management and Relay ready. Their running processes matched the executable paths under the new installation. Both listeners returned the same Management server key. Each arm completed a signed bidirectional 256-byte Relay exchange.

A third QEMU process kill at 19:45:11.956 UTC took A offline. Both of A's endpoints under observation became unreachable. B returned the matching Management key in 118 ms. Two new authenticated peers configured for both Relays selected B and exchanged traffic both ways in 1,554 ms. The surviving Management service also committed a native peer enrollment while A was absent. Power returned to A at 19:46:01 UTC. It booted the same disk with a different boot ID. All three sockets were present at 19:47:44 UTC. Both key reads matched, both Relay health checks returned 200, and authenticated round trips succeeded in 2,672 and 822 ms. All three enabled services on A reported zero restarts. This verifies selection of a surviving Relay for a new connection. A transfer of the prior live connection was not measured.

## Private MCP qualification

The Debian Management regression used a separate, disposable PostgreSQL role and a private Redis socket. It exercised the authenticated listener, role and deployment checks, rate limits, actual route middleware and withdrawal using a controlled account manager. Catalog, request parsing, paging, scope, missing input, signed observation, reply cutoff and withdrawal tests also passed.

A separate paired exercise used two pinned TLS listeners with independent ledger directories. A PostgreSQL-backed test issuer supplied signed authority and controlled reviewer identities. The operator adapter checked all six selected REST projections and twelve inspection shapes on both listeners. A separate native diagnostic discovered the eighteen tools and read peers and cluster health. Both listeners and the native diagnostic refused the withdrawn grant before assertion expiry. The returned test data came from an isolated fixture. The exercise does not establish independent production inventory, site-specific witness quality, production ingress or local owner approval. No tool can invoke the label executor or perform an account suspension.


The 2026-07-28 retest verified per-call version and capability checks, malformed and duplicate mirror rejection, encoded mirrors, unknown methods, structured results, catalog and cursor scope. The auxiliary test exercised JSON and finite event-stream parsing at the client, the three resource projections, template access, all three prompts, unknown selectors, withdrawal and cancellation. The provider emits JSON. A separate PostgreSQL and Redis trial checked the private Management route and both quota levels.

## Native session checks

Two Linux peers connected with their first map applied under kernel enforcement. An enrolled owner used the production OpenSSH proxy to authenticate with a fresh Dashboard session, verify the destination key and run `id -un` over the overlay. The requested unprivileged account matched. A foreground CLI extension on the destination retired its prior generation. In a separate run the policy deadline closed the connection under load. The client now handles a proxy hangup through the logout path and reports a failed transport when there is no remote exit status. The regression checked status propagation, and the issuer confirmed Dashboard retirement before expiration.

## Sign-in, browser and recovery regressions

A second guest started the native client after a cold boot. Its owner completed a fresh sign-in. The new daemon rejected an unprivileged logout with the correct local privilege guidance. The existing network interface and both IPv4 and IPv6 host listeners survived the local refusal. If a withdrawal actually goes to Management and cannot be confirmed, the client still closes locally.

Chromium reached the signed Dashboard through the enrolled TLS edge with a real interactive login. A live temporary access request revealed that the policy write could attempt a rule insert before its parent. The corrected transaction creates the parent and associates both SSH and VNC rules before its final peer binding. A non-deferrable PostgreSQL constraint and an injected final refusal confirmed that the transaction leaves both tables empty on failure. Startup now waits for the approved WebAssembly module's two public entry points. HTTP negotiation tests verified the exact compressed and plain module. The production export, fifteen browser component checks and two WebAssembly Relay checks passed.

The bounded snapshot assembly test covered 4,096 pages containing 131,072 events. A different guest trial verified every signed page and rejected every modified reply and wrong path. These tests used controlled senders. A cross-site witness and independently administered database promotion require their own evidence.

The private observer ran as an unprivileged service and Management read the resulting signed certificate inventory. A foreign account received no observation. Duplicate input, lost input and publisher shutdown returned unavailable. Reinstating the single measured leaf restored a current result. The signing seed was unreadable to Management.


## Browser sessions and targeted removal

Chromium obtained a Dashboard login with a fresh password and second factor. A temporary browser peer established the overlay through the second Relay. The WebAssembly SSH client verified the destination and ran `id -un` as the permitted unprivileged user. A connection retry while the overlay joined reused the existing peer. Logout removed its access, left the unrelated CLI tunnel live and exposed a lingering local terminal. The Linux session cleanup now terminates the child and ends its PAM session. The repeat check observed removal of the temporary records, replacement of the map, terminal closure and process exit.

The separate VNC trial used a browser-generated key and local approval. The browser displayed the virtual desktop at 1280 × 900. Logout removed the session key, closed the viewer and retired its peer. An ordinary account in the same organization and a principal in a different organization were denied both operations without a new peer. The trials used one enrolled destination. They do not establish console attachment, input control, simultaneous access to all destinations or the time of the last encrypted packet.

## Placement, clocks and discovery

The signed site inventory exercise read 64 site assignments in one account and checked isolation against an additional account. The receiving planner verified the export, selected dedicated slots and refused collisions. A one-way policy reached an approved application through a directly enrolled service peer. The listener followed a replaced tunnel interface. After a cold reboot, a native OpenSSH client used the approved endpoint to obtain a Dashboard session and complete the command. Guest firewall measurements found no attempt to reach another address on that service port. The issuer retired the Dashboard generation, both Linux CLI leases stayed active, and the temporary application policy was deleted. With the listener still active and both CLI leases unchanged, a new TCP attempt timed out while both overlay pings succeeded.

An authenticated owner created a fresh empty test group, created and read back a non-primary nameserver group for one private suffix with two UDP servers and no search expansion, then deleted both records. Independent SQL reads confirmed the group had no members or other policy references and removal left no assignment. This trial did not change DNS on a user's device.

The time installer checked an explicitly selected clock owner and source. A local stratum-10 reference synchronized the isolated guests. Their absolute UTC accuracy was not independently certified.

## Recovery and consistency

After a separate loss of the lab host, PostgreSQL retained 98,496 applied events. The reader checked the ordered prefix without trusting stored page counts and applied 32,576 missing records. The resulting 4,096 pages and 131,072 events matched. The reader refuses cursor or digest conflicts.

A live issuance could previously cause an unnecessary map supersession during login. Management now bounds the wait for an issuance checkpoint and replaces an unsent stale reservation only when its sequence still matches. A fresh login and sign-out under the revised Management process completed while the two native peers stayed connected. Withdrawal remains authoritative.

## Ubuntu installation and paired operation

Ubuntu 26.04.1 amd64 used the distribution-specific PostgreSQL 17.12 PGDG package. A clean package audit preceded service commissioning. The guest checked both local and remote PostgreSQL TLS and Redis, synchronized its clock with chrony and activated the host-built release using the supplied native installer. All 16 installer tests passed. The signed Dashboard installer refused changed material and the installed origin served the host pages and the reviewed WebAssembly client. The RDP and legacy callback routes stayed unavailable. The site inventory checks passed.

The Debian and Ubuntu Management services returned the same public key over TLS 1.3. Signal carried authenticated encrypted messages in both directions with owner acknowledgment. A missing owner returned unavailable. In a separate test an isolated additional Signal process lost its own Redis instance. Its authenticated readiness status changed from 204 to 503. The signed observer reported one healthy arm and a current negative result. The incorrect leaf pin returned unavailable instead. Neither live service was taken down during that exercise.

Standalone and Combined processes returned matching Management keys over TLS 1.3 in the Ubuntu guest. Combined rejected an inline store conflict and its ordinary listener returned 404 for the private MCP URL. This was a service smoke test. The browser sessions and all physical VM process cuts ran on Debian. No public site credentials or real customer infrastructure were used.

## Deployment limits

The external issuer and its checkpoint readers must be current together. Missing keys, timeouts, an expired head or an inconsistent grant stop authorization. Never lengthen the policy horizon to keep an overloaded site working. There is no optional-traffic activation bundled with the source. Keep each credential family and private destination disabled until it has independent reviewer material, a signed placement and passing site-specific measurements.

The only supported managed enforcement target is Linux with the required kernel controls. A temporary browser peer cannot request a native managed lease. Windows, Android, Darwin and generic userspace managed admission remain closed. Browser RDP and interactive proxy routes are excluded. Read [commissioning](COMMISSIONING.md), [host access](Host_Access.md), [issuer operation](ISSUER_STATE.md) and [guest testing](TESTING.md) before selecting a topology.
