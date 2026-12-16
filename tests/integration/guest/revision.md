> Historical result only. Reproduction tools for retired conversions are excluded. Use the [current fresh-site procedure](../../../docs/COMMISSIONING.md).

<!-- revision.md|tests/integration/guest/revision.md|rev 1.0.0 -->

# Identity cutover and installer tests in a Debian 13 guest

Run on a newly provisioned, disposable full-system amd64 QEMU VM. The guest harness creates test accounts, replaces PostgreSQL listener settings, changes the guest hosts file and temporarily installs systemd services. Never run these commands on a production server. Discard the encrypted or isolated guest disk, seed, SSH identities and temporary credentials after the run.

## Inputs

Use the [pinned Debian 13 image](../qemu/debian13-amd64.image.sha256), checking its published SHA-512 and the recorded SHA-256. Create a separate 12 GiB or larger qcow2 overlay and a NoCloud seed as in [the QEMU runner](../qemu/run.py). Use q35, two vCPUs, at least 1,152 MiB RAM for the application fixture, a UTC real-time clock and restricted user networking with SSH forwarded only to host loopback. Pin the guest host key in the SSH client. The guest needs systemd, a root-enabled test account, Python 3 with cryptography, openssl, sqv, iproute2 and PostgreSQL prerequisites. Verify the clock against UTC before certificate generation. The restricted network cannot use external NTP.

Acquire Trixie `InRelease` and `main/binary-amd64/Packages.xz` from one matching signed distribution snapshot. Preserve the originals. For each row of [the package lock](../../../docs/ha-parity/evidence/ubuntu-postgresql-tls/debian-packages.lock.tsv), select the signed filename, version, architecture, size and SHA-256, then download its exact Debian archive member. Use the standard server, client and libpq version `17.12-0+deb13u1`. The guest checks the release key, signed package index and all archives before local APT installation. If the distribution advances, use its matching historical snapshot. Changing the package closure requires another qualification run.

Build Linux amd64 binaries using the pinned Go toolchain and the [native build procedure](../../../docs/BUILD_DEPLOY.md). Use the normal Go optimizer, production native optimization `-O2` and at most eight simultaneous build jobs total. Test binary compilation can use the named `-O1` fixture. Do not execute any test on the build machine. From the repository root, an example host build of the additional tools and focused tests follows.

```sh
mkdir -p out/tests
go build -p 8 -mod=readonly -o out/tests/principal-migrate ./management/tools/principal-migrate
go build -p 8 -mod=readonly -o out/tests/identity-cutover ./management/tools/identity-cutover
go build -p 8 -mod=readonly -o out/tests/revisionpeer ./tests/integration/guest/revisionpeer
go test -c -p 8 -race -mod=readonly -o out/tests/jwt.test ./shared/auth/jwt
go test -c -p 8 -mod=readonly -o out/tests/authority.test ./management/server/authority
```

Transfer the following into the guest test account's home, using the same checkout for all source and binaries. Compare host and guest SHA-256 for the payloads.

| Guest path | Contents |
| --- | --- |
| `guest/` | All Python helpers under `tests/integration/guest/`, including this revision's fixtures |
| `pkg/` | `InRelease`, `Packages.xz`, `debian-packages.lock.tsv`, and all 22 packages under `debs/` |
| `tests/` | Executables from `out/tests/` |
| `payload/fixture.json` | [Guest input manifest](revision.fixture.json) |
| `payload/native/` | Installer Python files, `sources.lock.json`, `runtime.example.json` and the `systemd` template directory from `infrastructure_files/native/` |
| `payload/geo/` | `GeoLite2-City_20240305.mmdb` and `geonames_20240305.db` from `management/server/testdata/` |
| `payload/bin/` | The rebuilt `netbranch-server` and `redis-server` 8.12.2 from the pinned release |
| `payload/go-redis-9.24.1.zip` | GitHub source archive as pinned in the installer lock |

## Guest-only sequence

Use a clean VM. Mark only the isolated guest after checking its identity. Each revision entry point checks the root-owned marker and virtualization. Run the verifier tests as the unprivileged test account. The database cases use sudo to read a protected test DSN. A failing step requires investigation and an independent rerun with clean state.

```sh
set -eu
systemd-detect-virt --vm
cat /etc/os-release
date --utc --iso-8601=seconds
sudo -n install -o root -g root -m 0600 /dev/null /run/netbranch-qemu-stage01
sudo -n python3 guest/revision_postgresql.py --packages pkg
tests/jwt.test -test.v -test.timeout 15m -test.run '^Test'
sudo -n tests/authority.test -test.v -test.timeout 15m -test.run '^TestAuthority' \
  -authority-test-dsn-file /var/lib/netbranch-lab/management.dsn
sudo -n python3 guest/revision_migration.py --tool tests/principal-migrate
sudo -n python3 guest/revision_upgrade.py --tool tests/principal-migrate
sudo -n python3 guest/revision_acceptance.py --config payload/fixture.json \
  --peer-probe tests/revisionpeer --transition-tool tests/identity-cutover
```

The guest creates a test-only CA, two TLS identities and distinct random SCRAM credentials under `/var/lib/netbranch-lab`. Secrets are private to their guest principals. The database listener requires TLS 1.3 and limits each application login to its own database. The disposable upgrade copy temporarily grants the same Management role access to its clone and removes that access on cleanup. The conversion exercises one seeded owner with the stock schema. Its approvals belong only to the synthetic inventory.

The cutover check stops Management and uses a second, independent database copy. It assigns a synthetic previous fingerprint, compares two local plan digests, refuses mismatched or stale approvals and replays the same applied transition while checking the deployment marker. These test approvals are generated on one host. Site rollout still requires independent approval and comparison on the actual hosts.

The publisher signs independent ES256 credentials for two audiences. It exercises key publication and verifier admission. There is no vendor identity service, real directory, MFA operation or service grant in this fixture. Application HTTP and sealed peer RPC requests use the private guest loopback. Separate hosts, the public edge, tunnel packet flow, external revocation and HA failure domains require independent tests. Keep only allowlisted test output and public artifact digests. Never archive private profiles, access tokens, journal contents or guest images.
