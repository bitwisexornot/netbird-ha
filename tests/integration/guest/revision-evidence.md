> Historical result only. Reproduction tools for retired conversions are excluded. Use the [current fresh-site procedure](../../../docs/COMMISSIONING.md).

<!-- revision-evidence.md|tests/integration/guest/revision-evidence.md|rev 1.0.0 -->

# Debian 13 application and migration evidence

Rerun the [guest procedure](revision.md) from the same source revision. This record covers the isolated installer, site inventory and application boundaries. See the [qualification report](../../../docs/QUALIFICATION-261215.md) for other clients, availability and deployment limits.

## Execution boundary

On December 15, 2026, an isolated full-system QEMU 10.0.13 run used the Debian 13.8 amd64 generic cloud image, Linux `6.12.121+deb13-cloud-amd64`, TCG, q35 and two virtual CPUs. Package installation started at 2,688 MiB. Initial application checks ran after reopening that guest's disposable overlay at 1,536 MiB with a file-backed memory backend. The final server campaign used a separate clean overlay with 1,152 MiB of private RAM, a newly generated test trust root and independently provisioned databases. The virtual RTC followed host UTC. The guest had no external NTP synchronization. The only forwarded endpoint was guest SSH bound on host loopback. Application, test publisher, database and Redis traffic stayed on guest loopback. The operator was the test account `netbranchlab` with passwordless sudo inside this guest. The guest guard checked virtualization and the root-owned runner marker.

All application and test execution took place in QEMU. Host work covered source and package acquisition, compilation, image and seed preparation, SSH orchestration, and evidence collection. The Redis build used the locked 8.12.2 release, server target, TLS enabled, libc allocation, `OPTIMIZATION=-O2` and up to two make jobs. The bundled histogram, floating-point conversion and compressed bitmap dependencies were rebuilt with explicit `-O2` before the final link. This fixture uses a password-protected loopback Redis connection. It does not qualify a network Redis TLS deployment.

| Input | SHA-256 |
| --- | --- |
| [Debian image 20261209-2687](../qemu/debian13-amd64.image.sha256) | `003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0` |
| Trixie InRelease | `bfacad4ca61899ce20d4a0d439f29339f66541561b67506364efb88e27dee870` |
| main/binary-amd64/Packages.xz | `be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412` |
| [22-package lock](../../../docs/ha-parity/evidence/ubuntu-postgresql-tls/debian-packages.lock.tsv) | `48f5d242fafa6374aebf6c07ecd46b402d84bf84435511007a7fa79b7f5b574d` |
| postgresql-17_17.12-0+deb13u1_amd64.deb | `72443dcedfa0bdfa79dafdf414c18498b89929eeee1555e987c87154f3082fea` |
| go-redis-9.24.1.zip | `e5ff9c4c5461eae0306a1299c9df8f47aa87d330762d2d29fcbc4c03fe9e830b` |
| redis-full-8.12.2.tar.gz | `29541480b7c953f555e18f0405fa3444a4df60e0140fcbfb7064d151b528d29a` |
| Running redis-server | `6e1af1a0ca55c80426d73b8fa01dd8a4d4a97589478fb24daf02ab480d0c1cd2` |
| Combined netbranch-server before private route hardening | `ca0ab3ddd7a66e6a73076b20b5923a14908cc28d9c9f53a573fbb83ef853e410` |
| Combined netbranch-server with private route hardening | `87c27d477ede3f7072f7a49c99317a7bca35b6deb6afbf7d038051ea2c1da055` |
| authority test executable | `f2e8d62838cc757ddb766938183054e2dae60e68fc21c23969854997a61a8239` |
| principal-migrate | `3cd650a70429dd2e2c84efb8a2ab304e565f4c2aea9082461fc51e611fe7300b` |
| identity-cutover | `889b5ee3b6d53544064d696a0a5b0986ca5c5e748c15472970ecc63f5ad02a9e` |
| revisionpeer | `880d5ed229fad9c7276633f83e27113ca5d48213bd13a7b76ca1d0147a3f5660` |

The guest verified release signing key `41587F7DB8C774BCCF131416762F67A0B2C39DE4`, signed index size and hash, then the version, basename, architecture, size and SHA-256 of each locked package. APT used empty repository sources and installed local archives with automatic service start suppressed. The packaged cluster started under systemd after certificate and host authentication setup.

The first successful disk-backed campaign completed 72 structured fixture checks and the five database tests. Its installer sequence took 122 seconds. A subsequent Combined build changed private route enforcement. Before exercising it, the harness stopped the services, archived the two disposable databases inside the guest and created two empty replacements with the original roles. Both migration commands passed again. SQL confirmed one synthetic owner binding, publication epoch zero, no receipts and no leases before activation. The guest rechecked the server digest, virtualization and PostgreSQL package version at 10:14 UTC.

The [final event record](revision-events.jsonl) contains 72 passing observations. The first three describe the guest and signed package installation shared by both disk-backed runs. The next six cover the fresh database pair and upgrade copy. The last 63 cover the hardened server, from installer checks through deployment transition. The command exited successfully at 10:16 UTC. Records include repeated guards, lifecycle and timing observations. They are not a count of distinct tests. The guest parsed all 72 records and checked the identifiers, values and executable digests before publication. The file SHA-256 is `fb3727670ffa0d452837aef753b92ab43b548dd059b90cef91b1a001285ec39b`.

## Cases

| Result | Boundary | Observation |
| --- | --- | --- |
| PASS | Distribution PostgreSQL | Standard `17.12-0+deb13u1` server, client and libpq. Both application roles reached version 170012 on TLS 1.3. Plaintext was explicitly rejected by host authentication. |
| PASS | PostgreSQL authority | All five `TestAuthority` cases passed. They covered publication epochs, bindings and groups, receipts, sweep and extension, and the suspension fence. The guest command took 8.7 seconds including SSH on the disk-backed rerun. |
| PASS | Fresh owner | The inventory and a deliberately incorrect approval digest left the database empty. The reviewed plan applied twice. The second application returned a receipt, and exactly one approved owner remained. |
| PASS | Existing owner | A cloned stock schema with one synthetic owner refused missing, duplicate and cross-account bindings. Changed inventory invalidated approval. Apply and replay preserved the original user, account, owner role, supplied former issuer and inventory counts. Both migration commands together took 21.3 seconds. |
| PASS | Connection trust | The real installer required a matching CA and hostname for the test DNS endpoint. Both wrong-CA and wrong-host fixtures were refused even with a matching protected password entry. |
| PASS | Source and payload checks | Offline locked retrieval, failed retrieval without publication, repeated preparation, missing and corrupt artifacts, immutable release, wrong ELF architecture, invalid ownership, and occupied listener. |
| PASS | Activation, recovery, restart | Both unprivileged service identities ran their approved executables. The test compared both hashes and checked `pg_stat_ssl` on both application database pools after activation, recovery with no pending transaction, and reactivation after stopping both units. Every pool used TLS 1.3. The publication digest and epoch 1 survived all three cases. No separate human-identity database was configured. |
| PASS | Signed API access | An independently generated P-256 key was published over TLS 1.3. The approved Dashboard token resolved to the expected owner. User and version endpoints refused anonymous requests. Nine negative cases covered CLI audience, unrelated audience, array audience, unbound subject, different issuer, invalid signing key, malformed groups, expired bearer and a legacy token prefix. |
| PASS | Retired routes | Six probes with a valid Dashboard credential returned 404 or 405 without credential reflection, cookies or redirects. They covered instance discovery, setup, two authorization endpoints and two removed tool endpoints. The test repeated all six after recovery and restart. |
| PASS | Local withdrawal | Management immediately refused a previously valid bearer after disabling its binding. Re-enabling the binding did not revive the bearer. A fresh assertion issued after the suspension fence succeeded. |
| PASS | Deployment transition | With Management stopped, the service account reviewed a clone using a synthetic previous fingerprint. Two local plan runs matched. A disagreeing approval and a stale approval were refused. An approved transition and replay returned the same receipt and timestamp. Both the PostgreSQL authority ID and the Redis marker stayed unchanged. |

## Live Management peer

The peer probe exchanged WireGuard-sealed protocol messages with the installed Combined service over loopback HTTP/2. Each of the two disk-backed runs emitted 33 peer records, including setup and timing. All passed. Thirteen negative checks per run returned `Unauthenticated`.

* Registration without a credential failed. A signed CLI bearer registered the peer. An exact retry returned the original deadline. A wrong receipt type, foreign peer key, different intent, reused token or changed peer identity was refused.
* A reconnect with the original keys preserved the deadline. A fresh CLI credential extended the deadline. Both mutation retries and read-only receipt status requests returned the approved deadlines. Management rejected the superseded registration receipt and a second operation using the consumed extension credential.
* The first sync contained a network map and the extended expiry. Logout succeeded. From the start of logout to the active Management stream returning `Unauthenticated`, the guest measured 3,110 ms with the earlier binary and 104 ms with the hardened binary. Reconnect, registration retry, receipt status and sync all remained denied. These are two single observations in an emulated guest. They provide no evidence of a speedup, packet-withdrawal bound or production latency guarantee.

## Attempts and limits

The initial transfer of optional browser packages lost its SSH connection under host memory contention. A reduced-memory restart was killed during startup. Reopening the same verified overlay with file-backed RAM restored the guest and packaged PostgreSQL. Offline browser installation initially lacked a session bus provider. The first provider required a different DBus daemon version. The retry used the matching signed Trixie security package.

During concurrent compilation, the guest exceeded a 15-second local PostgreSQL inspection deadline on one intermediate conversion copy. SSH also timed out during that interval. The copy was retired after verifying it was the disposable clone and reloading the original host authentication rules. An intermediate server activation failed the 90-second readiness check under the same contention. The installer restored its prior state.

A separate run using a memory-backed overlay passed the package, database, authority and migration tests. The guest exited during the installer preflight, after the unavailable-source check. SSH reported exit 255. That attempt counts as incomplete. The rerun used the same payload, a new disk-backed overlay, new test credentials and an independently provisioned PostgreSQL cluster. The 22 archives and guest fixture were transferred over restricted SSH. The guest verified payload SHA-256 `035a37871bf2788d3339f98ce3adb3f60ad969ad9824ba9132fcde9784b1bcaa` and ran the package check at 10:05 UTC.

This is single-guest laboratory evidence. The synthetic publisher tests the application key and bearer contract only. No third party vendor source, live credentials, production database, production approval, independent witness or packet-level VPN test was used. A synthetic owner and a clone of the newly seeded stock schema cannot represent all historical deployment states. No cross-host TLS, service-to-service grant, WAN outage, NAT traversal, replication, certificate rotation, disaster recovery or operating-system client qualification is inferred.
