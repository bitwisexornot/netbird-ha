<!-- ubuntu-remote-postgresql-tls.md|docs/ha-parity/ubuntu-remote-postgresql-tls.md|rev 1.0.0 -->

# Ubuntu installer and remote PostgreSQL TLS qualification

This qualification exercises the native NetBranch installer and the live Combined application on an Ubuntu 26.04 amd64 QEMU guest. A separate Debian database guest supplies the PostgreSQL server over a private link. Each guest starts from a verified cloud image and uses an independent writable overlay. NetBranch's install, runtime and database profiles live inside the application guest. PostgreSQL is provisioned separately and runs under its own unprivileged identity.

The database host provides distinct Management, embedded Dex and activity databases and role logins. The remote acceptance procedure requires SCRAM on the authorized private connection and certificate verification by hostname. Installer preflight checks the roles and server through the distribution's PostgreSQL client. Application startup and authentication exercise the running Management and Dex drivers separately.

[Native installer](../../infrastructure_files/native/INSTALLER.md) · [Remote TLS configuration](stage03-postgresql.md#configure-a-remote-tls-connection) · [QEMU integration guide](../../tests/integration/README.md)

## Qualification result

**PASS.** All four actions exited successfully under full-system QEMU `10.0.13` with TCG. The application guest reported Ubuntu `26.04.1 LTS` and kernel `7.0.0-44-generic`. The database guest ran Debian 13 with kernel `6.12.121+deb13-cloud-amd64`. [Runner manifest](evidence/ubuntu-postgresql-tls/run.json)

| Action | Time | Verified behavior |
| --- | ---: | --- |
| Provision the Debian database | 152.904 s | Installed all 22 signed package inputs offline. The unprivileged PostgreSQL `17.12` service provided three writable, isolated SCRAM roles and accepted TLS for `postgres.netbranch.test`. The plaintext connection was refused. [Database provisioning log](evidence/ubuntu-postgresql-tls/action-01-postgresql.log) |
| Install the Ubuntu PostgreSQL client | 64.559 s | Verified and installed the three locked Ubuntu packages. `psql` reported version `18.7`. Ubuntu supplied the client and Debian supplied the server. [Ubuntu client log](evidence/ubuntu-postgresql-tls/action-02-ubuntu-installer.log) |
| Qualify the Ubuntu installer and application | 462.076 s | The service received its own artifact tree. Preflight verified PostgreSQL `170012` by hostname with its private CA. Both the installer and `psql` refused a wrong CA and a mismatched hostname, and the server refused plaintext. The Dex tests checked DSN parsing and a live, read-only TLS query through the HA owner-registration connector. The installer passed offline source and release checks, occupied-listener and active-configuration guards, interrupted activation, failed-readiness rollback, failed-stop recovery and committed-generation recovery. The unprivileged Combined service authenticated an OIDC owner, created a setup key and wrote to the separate stores. Restart and recovery preserved the owner, writes, database service lifetime and passfile. [Ubuntu installer and application log](evidence/ubuntu-postgresql-tls/action-03-ubuntu-installer.log) |
| Audit application writes and live TLS on Debian | 8.055 s | PostgreSQL confirmed isolated Management owner and setup-key records, the embedded Dex owner and the matching activity event. Every observed connection from Ubuntu across the three application roles used TLS. The database and application journals passed their credential checks. The evidence redactor masked the `setup_key` field in the audit log. [Database audit log](evidence/ubuntu-postgresql-tls/action-04-postgresql.log) |

The initial run stopped during local PostgreSQL package installation with APT exit `100`. The replay installed those same authenticated files using local APT acquisition with repositories and index lists disabled. A separate mixed-image smoke passed private TCP and guest input isolation. The single-guest Debian runner regression passed the guest guard, readiness, controlled failure, cleanup and evidence checks in `4.344` s.

This qualification covers one Combined service and one external PostgreSQL instance using server-authenticated TLS and SCRAM. The HA setup check covers the connector's live TLS session. The [Debian HA qualification](stage08-evidence.md) records separate service failover and fault-recovery measurements.

## Image provenance

The Ubuntu image is release serial `20261129`, `ubuntu-26.04-server-cloudimg-amd64.img` with SHA-256 `28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d`. Canonical's detached signature on the published `SHA256SUMS` validated with Ubuntu's Cloud Image signing key fingerprint `D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81`. The signed manifest is dated December 4, 2026. [Ubuntu Cloud images](https://cloud-images.ubuntu.com/releases/resolute/)

The Debian database guest uses cloud build `20261209-2687`, with SHA-256 `003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0`. Both images have repository locks. [Ubuntu image lock](../../tests/integration/qemu/ubuntu26-amd64.image.sha256) · [Debian image lock](../../tests/integration/qemu/debian13-amd64.image.sha256)

## Package provenance

| Guest | Package inputs | Verification |
| --- | --- | --- |
| Debian 13.8 Trixie database | `postgresql-17_17.12-0+deb13u1_amd64.deb`, SHA-256 `72443dcedfa0bdfa79dafdf414c18498b89929eeee1555e987c87154f3082fea`, with matching PostgreSQL client and `libpq5`. | The Debian guest verifies the Trixie `InRelease` signature using stable release key `41587F7DB8C774BCCF131416762F67A0B2C39DE4`. It checks the signed `Packages.xz` digest and each package's name, version, size and SHA-256. The 22-package lock SHA-256 is `48f5d242fafa6374aebf6c07ecd46b402d84bf84435511007a7fa79b7f5b574d`. [Debian package lock](evidence/ubuntu-postgresql-tls/debian-packages.lock.tsv) |
| Ubuntu 26.04 Resolute installer | `postgresql-client-18` and `libpq5` `18.7-0ubuntu0.26.04.1`, plus `postgresql-client-common` `290ubuntu1`. | Host acquisition verifies the Resolute archive signatures with key `F6ECB3762474EDA9D21B7022871920D1991BC93C`. The Ubuntu guest verifies the staged package hashes, performs an offline package installation and checks the actual installed versions. The three-package lock SHA-256 is `16e8e49a3c2492a8f2e09f4efb5f75d7f64d4b67bd93f7aee1232913d11f59a2`. [Ubuntu package lock](evidence/ubuntu-postgresql-tls/ubuntu-packages.lock.tsv) |

The Debian packages came from the Trixie stable release dated November 21, 2026. Its signed `InRelease` SHA-256 is `bfacad4ca61899ce20d4a0d439f29339f66541561b67506364efb88e27dee870` and its `main/binary-amd64/Packages.xz` SHA-256 is `be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412`. Ubuntu's common client package came from `resolute`, and the client and `libpq5` came from `resolute-security`. [Debian archive](https://deb.debian.org/debian/) · [Ubuntu archive](https://archive.ubuntu.com/ubuntu/)

## Reproduce the qualification

Prepare the host and verified cloud images using the [QEMU integration guide](../../tests/integration/README.md). Acquire the distribution packages and their signed metadata on the host. The two guest package locks use one tab-separated line per package with name, version, SHA-256 and `.deb` filename, without a header. Use independent input directories for the Ubuntu installer guest and the Debian database guest. Keep these directories private and separate from the evidence directory.

From the repository root, use Go `1.26.10` and the standard host C and C++ compilers. The Combined payload uses normal Go optimization and native `-O2`. The focused Dex test executable uses native `-O1`. The build job limits allow up to eight concurrent jobs across both commands. Run the resulting Go test executable inside the Ubuntu guest.

```sh
app_inputs=/path/to/private/ubuntu-inputs
mkdir -p "$app_inputs/bin"
CGO_ENABLED=1 CC=gcc CGO_CFLAGS=-O2 CGO_CXXFLAGS=-O2 GOTOOLCHAIN=local \
  go build -trimpath -buildvcs=false -mod=readonly -p 6 \
  -ldflags='-X github.com/bitwisexornot/netbranch/version.version=0.85.1' \
  -o "$app_inputs/bin/netbranch-server" ./combined
CGO_ENABLED=1 CC=gcc CGO_CFLAGS=-O1 CGO_CXXFLAGS=-O1 GOTOOLCHAIN=local \
  go test -c -trimpath -buildvcs=false -mod=readonly -p 2 \
  -o "$app_inputs/bin/dex-tls.test" ./idp/dex
```

| Location relative to its input directory | Ubuntu installer guest | Debian database guest |
| --- | --- | --- |
| `guest/` | Copy `ubuntu_remote_installer.py`, `ubuntu_postgresql_client.py`, `stage01.py`, `stage03.py`, `stage03_lifecycle.py`, `stage03_postgres_app.py` and `version_probe.py` from `tests/integration/guest/`. | Copy `remote_postgresql.py` and `stage01.py`. |
| `packages/` | Provide `ubuntu-packages.lock.tsv` and the three `.deb` files under `debs/`. | Provide the signed `InRelease`, corresponding `Packages.xz`, `debian-packages.lock.tsv` and the locked `.deb` files under `debs/`. |
| `bin/`, `native/`, `geo/` and `sources/` | Provide the two compiled executables, a copy of `infrastructure_files/native/`, and `GeoLite2-City_20240305.mmdb` and `geonames_20240305.db` from `management/server/testdata/`. Download `sources/go-redis-9.24.1.zip` from GitHub and verify it with the [installer source lock](../../infrastructure_files/native/sources.lock.json). | — |
| `app-inputs/` or `db-inputs/` | Provide `root-ca.crt` and an unrelated `wrong-ca.crt`. | Provide `root-ca.crt`, `server.crt` and mode-`0600` `server.key`. The CA signs a server certificate whose DNS SAN is `postgres.netbranch.test`. |
| `main.password`, `auth.password` and `events.password` inside the credential directory | Put a distinct disposable role password of 48 to 128 lowercase hexadecimal characters in each mode-`0600` file in `app-inputs/`. Generate each password with a separate `openssl rand -hex 24` call. | Copy the same three role password files into `db-inputs/`, mode `0600`. |

Create `ubuntu-installer.json` in the Ubuntu input directory.

```json
{
  "installer": "native/install.py",
  "artifact_dir": ".",
  "binaries": ["netbranch-server"],
  "source_archive": "sources/go-redis-9.24.1.zip",
  "services_helper": "services.py"
}
```

Create `remote-postgresql.json` in the Debian input directory.

```json
{
  "schema": 1,
  "inrelease": "packages/InRelease",
  "packages_index": "packages/Packages.xz",
  "package_lock": "packages/debian-packages.lock.tsv",
  "packages": "packages/debs",
  "credentials": "db-inputs",
  "owner_email": "ubuntu-tls-owner@example.test",
  "setup_key_name": "ubuntu-tls-audit-marker"
}
```

The [topology](../../tests/integration/qemu/ubuntu-remote-postgresql-tls.example.json) assigns `172.30.67.10` to Ubuntu and `172.30.67.11` to Debian. It provisions the database first, installs Ubuntu's distribution client, exercises the Ubuntu installer and Combined application, then audits PostgreSQL from the database guest. The runner enforces an offline guest network with a private link between the two guests.

```sh
db_inputs=/path/to/private/debian-inputs
python3 tests/integration/qemu/run.py \
  --image /path/to/verified/ubuntu-26.04-server-cloudimg-amd64.img \
  --image-sha256 "$(awk '!/^#/ {print $1}' tests/integration/qemu/ubuntu26-amd64.image.sha256)" \
  --peer-image /path/to/verified/debian-13-genericcloud-amd64.qcow2 \
  --peer-image-sha256 "$(awk '!/^#/ {print $1}' tests/integration/qemu/debian13-amd64.image.sha256)" \
  --topology tests/integration/qemu/ubuntu-remote-postgresql-tls.example.json \
  --artifacts "$app_inputs" --peer-artifacts "$db_inputs" \
  --redact-from /path/to/private/fixture-secret-values \
  --output /path/to/new/ubuntu-remote-tls-evidence \
  --accel tcg
```

Use disk-backed temporary storage for both guest overlays, package bundles and action logs. Put one literal fixture password per line in the protected redaction file. Review the manifest and guest outputs before sharing the evidence.
