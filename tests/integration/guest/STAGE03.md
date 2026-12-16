<!-- STAGE03.md|tests/integration/guest/STAGE03.md|rev 1.1.0 -->

# Native installer acceptance in QEMU

> **Historical test record.** These scenarios describe the pre-cutover branch. Local sign-in, enrollment and browser flows have been retired. For current checks, use the [revision fixtures](README.md#current-identity-and-installer-coverage).

Run the [native QEMU harness](../README.md) with the locked Debian 13 amd64 image. Use a clean guest for each acceptance case. The prerequisite fixture provisions disposable PostgreSQL 17.11 and its scoped roles before invoking the installer. NetBranch checks the existing server and activates only its own services. The database packages described by this fixture are test inputs. For production, follow the [PostgreSQL prerequisites](../../../docs/ha-parity/stage03-postgresql.md).

## Choose the PostgreSQL guest input

Use any trusted amd64 PostgreSQL server `.deb` providing version 17.11 or newer that is compatible with the QEMU guest. Supply the matching client package and runtime dependencies when the server package does not include them. The native installer verifies the running server and authenticated database roles independently of the package name. The checked automated fixture verifies its exact package and companion library digests to reproduce the recorded run. Use the following separate procedure to test a different package.

1. Start a disposable full-system Debian or Ubuntu amd64 QEMU guest. Obtain and verify the server, client and dependency packages on the host against your distribution or vendor's published checksums. Transfer them before running the guest tests so the guest can stay isolated from the Internet.
2. In the guest, install the verified packages using the database distribution's procedure. For a standard Debian or Ubuntu package set, `sudo apt-get install --no-download ./packages/*.deb` from the input directory uses the supplied packages and does not fetch missing dependencies. Start the server under its normal unprivileged PostgreSQL account and confirm its version using `SHOW server_version_num;` in an administrator's `psql` session. The minimum accepted value is `170011`.
3. Bind the guest database to numeric loopback, restrict `pg_hba.conf` to the test logins, and provision disposable Management, Dex and activity databases and roles. Use writable UTF-8 databases, `READ COMMITTED`, and SCRAM as described in the [PostgreSQL guide](../../../docs/ha-parity/stage03-postgresql.md). Keep the database outside NetBranch's activation unit list.
4. Copy the tested Combined executable, verified selected GitHub sources, and native scripts into the guest. Populate the installer and service profiles with the actual binary SHA-256, real database address and protected test passfiles. Follow the [protected file layout](../../../infrastructure_files/native/INSTALLER.md#protected-files-and-service-ownership) and run `check`, `dry-run`, installer `prepare`, service `prepare`, and `activate` from inside the guest. Verify the Combined `/api/instance` readiness path and an authenticated sign-in. Use a fresh overlay to repeat a case, and record the PostgreSQL package digests, guest image checksum, binary SHA-256 and redacted results.

## Guest inputs

| Guest path | Input |
| --- | --- |
| `native/` | The current installer directory, source lock, PostgreSQL preflight helper and systemd templates. |
| `guest/` | `stage01.py`, `stage03.py`, `stage03_lifecycle.py`, `stage03_postgres_app.py`, `stage03_transport.py`, `installer_postgres.py`, `native_stores.py`, `run_go_suite.py`, and `version_probe.py`. |
| `bin/netbranch-server` and `bin/netbranch` | Combined and Linux client built on the host. |
| `bin/netbranch-stage02` and `bin/stage03-transport.test` | Reference client and host-compiled transport probe for the transport case. |
| `bin/redis-server`, `bin/redis-cli`, `bin/turnserver`, `bin/traefik` | Native executables from the releases prescribed by the [GitHub source lock](../../../infrastructure_files/native/sources.lock.json). |
| `sources/go-redis-9.24.1.zip` | Verified direct GitHub download for the offline source checks. |
| `packages/` | PostgreSQL and Debian ICU fixture files listed in the [installer fixture manifest](stage03.example.json). |
| `geo/` | The pinned geographic assets in the [the original guest fixture](stage01.py). |
| `installer.json` and `transport.json` | Copies of the [installer](stage03.example.json) and [transport](stage03_transport.example.json) manifests. |

Compile the guest input binaries using the Go toolchain in `go.mod` and the host's system GCC. Keep eight or fewer shared build jobs. These are test artifact commands. Follow the [native build guide](../../../docs/BUILD_DEPLOY.md) for production flags.

```sh
artifacts=/absolute/path/to/guest-inputs
mkdir -p "$artifacts/bin"
CGO_ENABLED=1 CC=gcc CGO_CFLAGS=-O1 CGO_CXXFLAGS=-O1 \
  go build -mod=readonly -p 8 -o "$artifacts/bin/netbranch-server" ./combined
CGO_ENABLED=0 go build -mod=readonly -p 8 -o "$artifacts/bin/netbranch" ./client
CGO_ENABLED=1 CC=gcc CGO_CFLAGS=-O1 CGO_CXXFLAGS=-O1 \
  go test -mod=readonly -p 8 -tags=stage03_transport -c \
    -o "$artifacts/bin/stage03-transport.test" ./tests/integration/guest/transport
```

## Select an acceptance action

| Guest command | Coverage |
| --- | --- |
| `sudo -n python3 guest/stage03.py preflight --config installer.json` | Read-only check and dry run against the preinstalled database, verification of a GitHub source already obtained on the host, refused missing sources without guest egress, and protective checks for payload checksum, release immutability, executable architecture and configuration ownership. |
| `sudo -n python3 guest/stage03.py lifecycle --config installer.json` | Occupied-port refusal, fresh and repeated native activation, persisted state, readiness rollback, failed-stop recovery and interruption before or after commit. |
| `sudo -n python3 guest/stage03_postgres_app.py --config installer.json` | PostgreSQL-backed Management, embedded OIDC and activity stores, separate role ownership and authenticated restart. |
| `sudo -n python3 guest/stage03_transport.py --config transport.json` | Live REST and HTTP/2, encrypted Management sign-in, Signal streams, cancellation and connection reuse, two client revisions and native Redis plain and TLS paths. |

Use [the native installer topology](../qemu/native-installer.example.json) for preflight and lifecycle. Run the PostgreSQL application check with its own topology action from the table. For a preflight-only run, save the following topology as `installer-preflight.json`. Select a free host SSH port and use a separate evidence directory for each invocation. For the lifecycle and PostgreSQL application actions, allow up to 720 seconds. For the transport action, use the transport manifest and allow up to 420 seconds.

```json
{
  "boot_timeout_seconds": 360,
  "nodes": [
    {"name": "installer-preflight", "role": "installer", "ssh_port": 22550, "memory_mib": 2048}
  ],
  "actions": [
    {
      "node": "installer-preflight",
      "command": ["sudo", "-n", "python3", "guest/stage03.py", "preflight", "--config", "installer.json"],
      "timeout_seconds": 620
    }
  ]
}
```

```sh
python3 tests/integration/qemu/run.py \
  --image /absolute/path/to/debian-13-genericcloud-amd64.qcow2 \
  --image-sha256 003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0 \
  --topology /absolute/path/to/installer-preflight.json --artifacts "$artifacts" \
  --output /absolute/path/to/new-evidence-directory --accel auto
```

For a focused post-commit recovery check, use [the recovery topology](../qemu/stage07-activation.example.json). Supply the installer directory, the same PostgreSQL and ICU fixture files, and the shared guest helpers. This fixture uses the guest's Python interpreter as a temporary native listener. It interrupts final activation journal cleanup and verifies that recovery preserves the committed generation and its running service invocation.

Keep each redacted action log and its `run.json` manifest. Record actual guest and artifact identities, action time, exit code, and named assertions. Keep temporary credentials within the test guest.
