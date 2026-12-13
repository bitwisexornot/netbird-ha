<!-- INSTALLER.md|infrastructure_files/native/INSTALLER.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Native installer

Run prerequisite setup on Debian 13 Trixie amd64 using verified local
inputs, then execute `install.py` with a private JSON configuration. Ubuntu
26.04 amd64 is accepted by the installer ABI policy. Validate its runtime
packages on that target before deployment.

Use [install.example.json](install.example.json) as the field reference.
Create a caller-owned copy with mode `0400` or `0600`. Give the installer
canonical absolute paths for the private cache, staged input directory and
installation root. Keep the three trees disjoint. Use root-owned, protected
directories to install and activate native services.

| Configuration field | Purpose |
| --- | --- |
| `schema` | Use `1`. |
| `install_root` | Versioned releases and an active-generation pointer. |
| `artifact_dir` | Local directory holding known source archives and precompiled payloads. |
| `cache_dir` | Caller-owned source cache with mode `0700`, created only when fetching. |
| `release` | Generation identifier, for example `0.85.1-ha.stage03`. |
| `payloads` | Map destination names to a path relative to `artifact_dir`, verified SHA-256, and `executable` or `data` mode. Include `bin/netbird-server` for staging. The executable class requires a Linux amd64 ELF. |
| `sources` | Optional list of exact basenames from the [source lock](sources.lock.json). Include all raw inputs the current run is intended to verify. |
| `runtime` | Optional absolute path to the protected runtime profile. Required for `activate` and `recover`. |

Payload files stage under the `bin/` and `share/` directories and become
readable by the service users. Keep secrets, credential paths and database
state in their dedicated persistent directories outside these generations.
Generate build hashes from the exact staged binaries. Keep the reviewed build
provenance with those hashes.

## Commission the deployment

Verify the inputs, stage the immutable release, and prepare the selected
native units before activation.

```sh
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json check
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json dry-run
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json stage
sudo python3 infrastructure_files/native/services.py --profile /etc/netbird-ha/services.json check
sudo python3 infrastructure_files/native/services.py --profile /etc/netbird-ha/services.json prepare
```

Run `check` and `dry-run` with the appropriate operating identity to read
the private configuration and runtime profile. Both verify inputs
without changing storage or services. `stage` creates the immutable
release generation. Reusing a generation is safe when bytes and modes
match. Record a different generation for changed bytes. The service
preparer creates the unprivileged service users and writes the native
units from its separate private profile. Configure the readiness checks
and bound ports in a protected copy of [runtime.example.json](runtime.example.json)
before activating. Match every declared port to the address and protocol in
the corresponding service configuration. List dependencies before their
consumers so that dependencies start and pass readiness first. The readiness
endpoint must be a declared TCP port with a concrete local address. HTTP
readiness requires a successful response from the specified path. TCP
readiness verifies that the port accepts connections.

For the first activation of a new local PostgreSQL store, start the prepared
PostgreSQL unit and wait for its declared readiness endpoint before provisioning
database roles. Copy the install configuration and point its `runtime` field
to a PostgreSQL-only profile to have the installer wait for readiness. Provision
the roles before activating a Management configuration that uses them. Keep
PostgreSQL state and its role credentials with the protected configuration
across release switches. [PostgreSQL provisioning](../../docs/ha-parity/stage03-postgresql.md)

```sh
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install-postgresql-first.json activate
sudo python3 infrastructure_files/native/services.py --profile /etc/netbird-ha/services.json provision
```

Activate the prepared release and verify authenticated application access
through the intended route. The installer starts the selected services for the
current boot. Enable the intended units separately if they should start on
reboot, and verify their startup dependencies and readiness after a boot.

```sh
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json activate
```

## Recover an interrupted activation

Use the same protected runtime profile to recover an interrupted activation
before staging another generation.

```sh
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json recover
```

Recovery retains the candidate when the current pointer and committed metadata
agree on a new activation state. For a repeat activation that writes a journal
with identical generation and runtime settings, the commit point is journal
removal. Before either commit point, recovery restores the prior release and
service set. A failed stop keeps the journal available for retry and prevents
the installer from moving the release pointer during rollback.

For a maintenance cutover, quiesce writers and back up the main, identity,
event and any dedicated access-log stores. Preserve the selected release,
protected service configuration, systemd units, datastore and signing keys,
and Redis authority or durable state with those backups. When a rollback
requires restoring the databases or protected files, complete those steps on
a clean, stopped deployment before starting the old binaries. Use the
installer to recover release activation and the maintenance runbook to
restore data. [Upgrade and rollback](../../docs/ha-parity/stage07-upgrade.md)

## Native edge

Stage the pinned `bin/traefik` executable as an additional payload and add the
top-level `edge` settings from [edge.example.json](edge.example.json) to the
protected service profile. The service preparer generates the static file,
routes and protected TLS bundle. Include `netbird-ha-traefik.service` after its
local backends in the runtime profile. List its public TLS port and the
private loopback readiness port, then use `/ping` as the HTTP readiness probe
on the latter. Verify an actual HTTPS route before opening the public endpoint.
See the [native edge guide](../../docs/ha-parity/stage06-edge.md) and the
[backend listener and trust settings](../../docs/ha-parity/native-edge-trust.md).

## Native gRPC source cache

Native C++ gRPC is a separate source input. Installed Go binaries contain
their verified Go module graph. For source-only retrieval, the installation
JSON may omit `payloads` and `runtime`.

```sh
python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json fetch
python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json extract-grpc
```

`fetch` verifies an existing cached archive or imports the verified archive
from `artifact_dir` first. When the archive is absent, it can retrieve the
pinned official gRPC 1.86.0 archive over HTTPS. The redirect policy admits
the exact corresponding GitHub codeload URL. Other sources stay local. Add
the pinned archive to `artifact_dir` and run `fetch` to seed the cache in
an offline target. An invalid existing cache entry fails verification before
it can replace or contaminate a verified generation.

`extract-grpc` extracts from the verified cache in a temporary directory
before atomic publication. The code retains only regular files, directories
and relative in-tree symbolic links from the pinned source. Reuse checks the
full tree, including file bytes, expected modes and link targets. The upstream
source archive has independent providers and git submodules that any C++
build must stage under separately verified locks before configuring CMake.
