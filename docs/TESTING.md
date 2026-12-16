<!-- TESTING.md|docs/TESTING.md|rev 4.1.0 -->
# Testing in QEMU

Start with [commissioning](COMMISSIONING.md) and record the [current qualification scope](QUALIFICATION.md). Historical authentication and conversion fixtures cannot qualify the current release.

Use the [native integration harness](../tests/integration/README.md) for runtime checks. Keep guest image and artifact checksums, scope, versions, build inputs, and nonsecret evidence with each test result.

Measure the client-visible result of each failover. Retain a separate authenticated probe for state that remains available, such as an unrelated peer or another tenant.

A disconnected guest, missing required binary, expired readiness wait, or failed cleanup must fail its declared check. Track required cases separately from optional integration suites that need additional test inputs. Keep authorization headers, setup keys, issuer bootstrap passwords, and database credentials out of logs and committed configuration.

## Reproduce a qualification lane

1. Define the roles, protected inputs, positive work, refused requests and externally observed result for each case. Record a digest of every executable actually installed.
2. Check out the recorded Git tree and build its product and Go test executables on the host. Use `go test -c` for test executables. Keep the manifest's package-relative data beside executables that read it. Use the recorded tags and options for race instrumentation and privileged network tests. [Build setup](BUILD_DEPLOY.md) · [Privileged tests](testing-privileged.md) · [Native end-to-end suites](../e2e/README.md)
3. Prepare an artifact directory with reviewed host-built executables and the selected guest files. Use the [GitHub source lock](../infrastructure_files/native/sources.lock.json) for current dependencies and the fixture's manifest for any independent test data. Prepare a disposable PostgreSQL 17.11 or later service for installer qualification. Use synthetic credentials and restrict their permissions.
4. Run with the locked guest image and a fresh output directory. Reproduce the indicated acceleration mode and provision the specified guest memory and virtual CPUs.

   ```sh
   python3 tests/integration/qemu/run.py \
     --image /verified/debian-13-genericcloud-amd64.qcow2 \
     --image-sha256 "$(awk '!/^#/ {print $1}' tests/integration/qemu/debian13-amd64.image.sha256)" \
     --topology /fixtures/selected-topology.json \
     --artifacts /fixtures/selected-inputs \
     --output /evidence/new-run \
     --accel tcg
   ```

Review the runner's `run.json` and the redacted guest action logs together. Record the actual action exit and named case outcome. A prior qualification result or a narrower successful action can support a specific assertion when identified by its own build and topology. Required cases missing from the release rerun remain visible in the qualification record.

## Native installers on both distributions

Run one clean installation on each target. Use distribution-matched libraries and a stock PostgreSQL 17.11 or later package. The Debian trial uses 17.12-0+deb13u1. Ubuntu must use a build for 26.04, with a trusted repository signature and matching dependencies. Keep the database package separate from the source and application payload. Record the package version using `dpkg-query -W postgresql-17` inside the guest.

1. Start from the distribution image, provision a separate operator and service identities, and check the wall clock against a separate witness. Preinstall the required PostgreSQL client tools, Python, cryptography, PyYAML, CA bundle and native runtime dependencies. Enable the systemd units for the dependencies that must survive reboot.
2. Test the remote database connection with a valid host name, separate per-role SCRAM passfiles and `verify-full`. Repeat with the wrong CA and host name and verify that neither creates a release. Check a read-only server and an unprotected file separately. Use disposable databases and a separate private subnet for the PostgreSQL-backed test executables.
3. Follow [the installer procedure](../infrastructure_files/native/INSTALLER.md). After preparation, compare each installed executable byte for byte with its host-built artifact. Confirm that no unapproved unit or secret was installed. Activate only when the enrolled issuer publications and both reader checkpoints are healthy. Confirm the original generation and active processes after a same-release recovery. Keep the prior writer fenced.
4. Probe the running gRPC endpoint over verified TLS. Require a signed peer exchange for a data-plane claim. Check Dashboard asset hashes, host-only routes, callback refusal and the placement observer's exact request. On Ubuntu record the limited smoke scope separately.

## Replica power loss on a disposable site

Use separate writable guest disks, a third guest for observation and a control peer. Confirm the instance IDs are distinct, common identity matches, the standby is ready and the witness can recognize both owners. Identify the exact QEMU process through its per-instance PID file and disk and console arguments. Record the boot ID and time on each arm. Hard-stop only the selected disposable VM, without requesting guest shutdown. Retain the original disk.

Observe the lost connection, refusal to deliver to the absent owner, re-registration and stale-owner expiry. Exchange fresh encrypted frames in both directions. Call the surviving Management endpoint and compare the authenticated server key. Check each Relay independently. Boot the original disk, verify a changed boot ID and record any automatic systemd retries. Require the original signing identity, consistent durable floors and renewed delivery with no manual deletion of ownership or withdrawal rows. Report database promotion, Relay continuity and a live tunnel as separate tests.

## Recovery volume

Compile the reader suite from the repository root on the build host. Install the resulting executable as root with mode 0755 under a root-owned path in a disposable guest.

```sh
go test -c -trimpath -o issuer-release.test ./management/server/issuerstate
```

Use a new PostgreSQL 17 cluster, a peer-authenticated local socket in `/var/run/postgresql` and an empty `issuer_reader_fixture` database. Keep this fixture separate from the application database. Verify the server's data directory and confirm no other test is using it. Run the following only in that guest.

```sh
runuser -u postgres -- /usr/local/bin/issuer-release.test -test.v -test.run '^TestRecoveryStreamingLimit$'
runuser -u nobody -- /usr/local/bin/issuer-release.test -test.v -test.run '^TestRecoverySignedStreamingLimit$' -test.timeout=30m -issuer-signed-snapshot
runuser -u postgres -- /usr/local/bin/issuer-release.test -test.v -test.run '^TestSponsoredAuthority$' -test.timeout=130m -issuer-guest-fixture -issuer-replay-pages=4096
```

The streaming case checks the 131,072-record limit and samples live Go heap. The signed case uses a disposable in-memory Ed25519 key and a fixture client digest. It runs the private reader and verifies the signed transcript for every page, rejects modified replies and a different operation path, and checks the client digest and terminal line feeds at both ends of the stream. It exercises neither external signing custody nor the TLS connection.

The SQL case uses a deterministic transport fixture and real database transactions. Start with four pages to measure cost before allocating the maximum run. Track WAL, free space, the terminal event count, page recovery after interruption, the first 32 delayed subjects and their later resolution. Check that the test schema is gone afterward. The harness timeout does not change any authority lifetime. In the scaled SQL case the first 32 pending subjects must resolve within one hour of their original issuance, including time spent assembling and replaying the manifest. Run independent signed transport and external-ledger drills as well.

### Cold restart with an interrupted fixture

For a separate power-loss run use a disposable PostgreSQL cluster and a retained virtual disk. Start the maximum-volume sponsor fixture as above. Wait for all 4,096 pages and a partially applied suffix in the private test schema. Record the operation ID, hash, durable cursor, counts and WAL before interrupting the disposable test guest. Recover the original disk, allow PostgreSQL to replay its own WAL, confirm that the original floor file and test schema still exist, and run the following with the same host-built reader suite.

```sh
runuser -u postgres -- /usr/local/bin/issuer-release.test -test.v -test.run '^TestRestartInterruptedReplay$' -test.timeout=55m -issuer-guest-fixture -issuer-restart-fixture
runuser -u postgres -- /usr/local/bin/issuer-release.test -test.v -test.run '^(TestRecoveryPrefix|TestIssuerWriter)$' -issuer-guest-fixture
```

The restart test assumes one isolated fixture, the original 35-event prefix, one matching protected floor and the original unexpired generations. Its controlled test sender regenerates the remaining events deterministically. The real worker requires the original operation, signed-state anchor and page contents, acknowledges only the complete recovery and must resolve all delayed subjects. The prefix regression checks mismatches, holes and partial pages. The writer regression checks lost replies and a temporarily future-dated acknowledgment. Observe the retained schema after the emergency test and dispose of that isolated guest after verification. Do not treat the recovery fixture as a repair utility for an installed site or a live exchange with a separate identity service.

## Temporary peer policy transactions

Compile the Management server tests on the host with `go test -c -trimpath -o browser-regression.test ./management/server`. Install that executable in the disposable guest and provision a separate empty `browser_policy_fixture` database on the private local PostgreSQL 17 socket. Run this command inside the guest.

```sh
runuser -u postgres -- /usr/local/bin/browser-regression.test -test.v -test.run '^TestBrowserPolicyForeignKey$' -browser-policy-fixture
```

The test requires an immediate foreign key from rules to their parent policies. It checks that a failed final identity binding rolls back both SSH and VNC policies and their rules. It then verifies successful policy creation and the exact peer, target, user and VNC session key associations. Use the actual browser and a commissioned destination to verify enrollment and session closure separately.

## Private operator checks

Read the [MCP profile](../management/internals/modules/mcpapi/README.md#client-contract) and the [observer procedure](../management/tools/mcp-observer/README.md). Use separate identities for a caller, a publisher and Management. A readable signing seed from the Management context fails the test. Verify an authorized signed reading, reject a foreign account and repeat after duplicate input, removed inventory, restoration and publisher shutdown. A successful HTTP connection alone cannot establish inspection freshness.

Build the following executables on the host.

```sh
go build -trimpath -o mcp-observer ./management/tools/mcp-observer
go test -c -trimpath -o api.test ./management/internals/modules/mcpapi
```

Copy them into a disposable systemd QEMU guest with the installed `nb-management` identity, OpenSSL and Python cryptography. Put the [guest procedure](../tests/integration/guest/mcp_certificate_service.sh), the two publisher unit pairs and a `catalog.sha256` file containing only the reviewed catalog digest in that directory. Run as root in the guest. Use a public leaf, never a server private key.

```sh
bash mcp_certificate_service.sh mcp-observer api.test /etc/netbranch/tls.pem
bash mcp_certificate_service.sh mcp-observer api.test /etc/netbranch/tls.pem pair.json pair-ca.pem
```

The second run requires two separately pinned healthy Signal replicas and a [pair description](../management/tools/mcp-observer/README.md#direct-signal-pair). The guest procedure installs an isolated socket and non-login service, points the trial at the supplied public CA and checks both replicas. It changes a local pin in the trial copy, requires unavailable, restores the reviewed pin and checks shutdown. It makes no edits to the installed service credentials or the running Signal instances. Recheck separately during an authenticated 503 and a real service outage. Keep service readiness, transport failures and source expiry distinct.
