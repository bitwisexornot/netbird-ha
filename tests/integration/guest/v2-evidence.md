> Historical result only. Reproduction tools for retired conversions are excluded. Use the [current fresh-site procedure](../../../docs/COMMISSIONING.md).

<!-- v2-evidence.md|tests/integration/guest/v2-evidence.md|rev 2.0.0 -->

# Generation two guest evidence

On December 15, 2026, one full-system Debian Trixie guest exercised the code under development. The [command ledger](v2-matrix.jsonl) keeps failed attempts and interrupted runs alongside later results. Each record identifies its own artifacts. A later build can change behavior. No result here certifies an entire final commit or authorizes a production rollout.

## Environment and scope

- The image was [Debian 13 genericcloud amd64](../qemu/debian13-amd64.image.sha256), SHA-256 `003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0`. The guest reported Debian 13.8 and kernel `6.12.121+deb13-cloud-amd64`. QEMU 10.0.13 ran q35, TCG and two virtual CPUs, with a fresh qcow2 overlay. Go 1.26.10 compiled the probes on the host. Test executables ran inside QEMU. Redis 8.12.2 was rebuilt with TLS, libc allocation, one build job and explicit `-O2`.
- The guest network used a restricted virtual uplink at `10.0.2.15` with SSH forwarded only on host loopback. Application traffic used guest loopback or isolated network namespaces. The PostgreSQL service used its fixture TLS name at `127.0.0.1:5432`. The two application roles used separate Management and activity databases. Publisher and Dashboard fixtures used test-only names and disposable keys. The guest clock followed the virtual RTC. No independent time witness, skew bound or independent packet observer was available.
- QEMU exited on signal 9 twice during concurrent work, once during Firefox navigation and once during database checks. Both times the offline image check found no errors. The same overlay booted again, and PostgreSQL returned its expected version. Guest RAM was 1664 MiB initially, then 1280 and 896 MiB. The interruptions are recorded separately from successful retries. A clean image check and successful SQL query do not establish crash consistency.
- The guest verified the Debian signature on the Trixie release and the hashes in the [22-package PostgreSQL lock](../../../docs/ha-parity/evidence/ubuntu-postgresql-tls/debian-packages.lock.tsv). PostgreSQL server, client and libpq all reported `17.12-0+deb13u1`. The Debian InRelease and amd64 Packages.xz hashes were `bfacad4ca61899ce20d4a0d439f29339f66541561b67506364efb88e27dee870` and `be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412`.
- [Browser dependencies](browser-v2.lock.tsv) record 150 file hashes. The initial D-Bus user-session package required a different daemon. The retry used the matching security update. Signed security InRelease and amd64 Packages.xz hashes were `695345760b05cc3d35e0345b15847a485f3fb9196a295419ca246d91b44212e2` and `9f7ebbcdfbc988e3ec0f096aa4760af609a3fedd8867e9781ebd130d172fdb6e`. The shell inventory probe also required nftables 1.1.3-1. Its package hashes are in the ledger.

## What ran

| Status | Boundary | Observation and limit |
| --- | --- | --- |
| PASS | PostgreSQL | Verified TLS 1.3 for two roles. Plaintext, wrong name and wrong CA were rejected. Both endpoints were local to this guest. |
| PASS | Installer regression | The initial generation-one compatible executables emitted 63 successful records between 12:18:57 and 12:22:20 UTC, including 33 peer records. The installer refused unavailable, incomplete, modified and incompatible inputs, invalid ownership and a busy port. Installed service hashes and TLS sessions were checked after activation, recovery and restart. This run preceded enforcement of signed cutover. |
| PASS | Peer regression | Encrypted loopback RPC covered registration, extension, sync and withdrawal. One Management stream closed in 3,407 ms under TCG. This is one timing sample. It does not measure tunnel packet cutoff. |
| PASS | Signed fresh site | A new database from template0 rejected unsigned migration. A signed owner plan applied and replayed, then upgraded through the same custody and export probes as the populated clone. |
| PASS | Signed principal conversion | A disposable copy of the populated site rejected unsigned apply and invalid reviewer and custodian signatures. Suspending the owner and then restoring it advanced the withdrawal fence. Two early positive attempts reused the old inventory and failed. A diagnostic build confirmed inventory drift. A fresh review succeeded and preserved the owner. |
| PASS | Generation upgrade and maintenance | Signed apply and status returned the same receipt. Repeated upgrade was rejected. Export contained one pseudonymous `deployment.upgrade` event and no repeat after its cursor. Direct owner disable failed at planning. A signed transfer to a missing successor failed and left ownership and audit unchanged. |
| PASS | Signed HA transition | A second local computation checked the SHA-256 fingerprint framing and review digest. Missing signatures and differing peer approvals were rejected. Apply and replay returned the same receipt and preserved the isolated Redis marker. The test used two distinct Ed25519 reviewer keys and a third custodian key under one test process. |
| PASS | Kernel packets | Two independent WireGuard pairs carried real IPv4 UDP payloads in both directions. The leased pair was blocked before grant, after explicit withdrawal, at expiry after its writer exited and after a renewed wall deadline. The control peer remained usable. Two earlier attempts used overlapping fixture ports. This test exercised the kernel gate directly. |
| PASS | Browser | Chromium 156.0.8078.79 exercised MFA, API headers, renewal and sign-out. Firefox ESR 153.5.1 exercised keyboard MFA rejection and success, secret clearing, authenticated API access, storage checks, independent tabs and logout with a separate trusted root and leaf. The first Firefox navigation failed and the second was interrupted. No Firefox renewal claim is made. |
| PASS | Release executable startup | The guest matched SHA-256 for the rebuilt netbranch-server, proxy, netbranch-roster, portalguard and issuer-sync, then each executable returned usage text with exit zero. This smoke test did not repeat the installed-service or browser campaigns with these rebuilt artifacts. |

## Repeating the probes

Use a disposable, marked Trixie guest prepared by the [QEMU runner](../qemu/run.py) with a writable overlay. Install only verified packages. Run [revision_postgresql.py](revision_postgresql.py) with its offline package directory. Place the guest scripts together under `guest/`. The example names below refer to guest executables built from the corresponding source packages in this checkout. Keep PostgreSQL offline from all other application writers during migration. The tests temporarily add a dedicated SCRAM rule on loopback to the fixture cluster, restore its old host authentication file and drop the test database at exit.

```sh
sudo python3 guest/v2_upgrade.py --fresh \
  --principal tests/v2-signed-principal-migrate --upgrade tests/v2-sealed-upgrade \
  --maintain tests/v2-authority-maintain
```

The optional `--seed-only` switch instead accepts only `--principal` and creates a signed test owner in an empty disposable Management database. It discards the synthetic keys after seeding. Use `--fresh` for the complete signed progression.

The existing-site exercise needs the seeded regression fixture with its initialized Management HA row and no active clients. It makes a new clone and runs an isolated password-protected Redis process on loopback. Keep the original Management and Redis services stopped. Never run it against a production cluster. The test-only mapping, permission and backup digests do not attest to any actual backup.

```sh
sudo python3 guest/v2_upgrade.py \
  --principal tests/v2-signed-principal-migrate --upgrade tests/v2-sealed-upgrade \
  --maintain tests/v2-authority-maintain --cutover tests/v2-identity-cutover \
  --redis payload/bin/redis-server
```

Compile the Linux packet test with `go test -c -p 1 -tags integration -o v2-packet.test ./client/internal/leaseguard` on the build host. Copy it into the guest. Run the following command there with iproute2, WireGuard and nftables available. The probe refuses the initial network namespace.

```sh
sudo unshare --net tests/v2-packet.test -test.run '^TestKernelLeasePackets$' -test.v -test.timeout 3m
```

For Firefox, pin `console.example` to guest loopback, install the browser lock and run as a non-root guest user with the Dashboard export, freshly built portalguard and native Dashboard helper directory. The sibling edge files must match the export. The fixture creates a private NSS profile and starts WebDriver BiDi on loopback.

```sh
python3 -I guest/v2_firefox.py --site "$PWD/surface/site" \
  --guard "$PWD/surface/portalguard" --dashboard "$PWD/surface/dashboard"
```

## Reading the ledger

This snapshot closes at 12:35:19 UTC. It contains 101 job records with 74 PASS, 23 FAIL and four UNVERIFIED results. The failure count includes diagnostics, test setup errors and intermediate builds. The four interrupted jobs concerned browser, identity import, placement and fresh-site checks. Later results are retained separately. Successful jobs can contain individual skipped tests.

The ledger covers selected public-side commands from the shared guest queue across the contributing engineers. Jobs include reruns and intermediate builds. Each UTC interval estimates host-side elapsed execution from the recorded result and queue duration. For background jobs it includes polling delay. The guest timestamps above narrow the installed-service interval. Ordinary evidence hashes cover captured runner result records. Background hashes cover the concatenated observed output. The first browser installation ended in a package solver error before its exit marker. Its exit value is inferred from the explicit error handler and observed installer output. Raw captures and user data are excluded.

The source base is the initial checkout. The artifact digests identify tested executables or fixture inputs when available. No frozen source tree or independent build attestation was captured for every intermediate edit. The commands record disposable guest paths, including intermediate filenames. The historical compatibility run used the earlier command interfaces. Keep its results separate from the signed tests.

**UNVERIFIED** for cross-host failover, replicated PostgreSQL or Redis, actual operator custody, production ingress and browser sessions, full route-policy enforcement, transit forwarding, IPv6 tunnel cutoff, mobile and desktop OS behavior, power management and independent physical-host packet bounds. The producer has a separate private evidence boundary.
