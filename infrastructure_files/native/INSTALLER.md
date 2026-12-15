<!-- INSTALLER.md|infrastructure_files/native/INSTALLER.md|rev 1.1.0 -->

# Native installer for Debian and Ubuntu

Use Debian or Ubuntu amd64 with glibc, Python 3.11 or later, systemd, trusted HTTPS certificates and the distribution's PostgreSQL client providing `/usr/bin/psql`. Install the distribution's OpenSSL command-line tool if you configure the Traefik edge. Install and configure PostgreSQL 17.11 or later on the database host before preparing NetBird. The database host can be local or remote. It retains its own service management, patching and backups. Provision writable PostgreSQL stores and least-privilege roles using the [PostgreSQL guide](../../docs/IDENTITY_CUTOVER.md#database-and-trust).

## Before activation

The user-only deployment uses exactly two preflight database records, `management` and `events`. Remove any old identity database entry from this profile and keep its backup offline. Both single-node and replicated service profiles must reference a protected Management HA YAML file. [Approve principal bindings and transition the deployment](../../docs/IDENTITY_CUTOVER.md) before the first start. Install the TLS gateway and matching browser export as described in the [Dashboard guide](dashboard/README.md). Runtime readiness is the exact anonymous `GET /api/health/management` route. It returns 204 and exposes no account status.

## Prepare the profiles

Copy [install.example.json](install.example.json), [runtime.example.json](runtime.example.json), and [postgresql.example.json](postgresql.example.json) to a protected location. Prepare a separate, private service profile. For a local Combined unit, use the following structure.

```json
{
  "schema": 1,
  "install_root": "/opt/netbird-ha",
  "postgresql": "/etc/netbird-ha/postgresql.json",
  "services": {"netbird": "/etc/netbird-ha/server.yaml"}
}
```

Set the selected source names, versioned release identifier and actual payload SHA-256 values. Keep application configuration, credentials and persistent data outside the release tree. Protect the installer, service and PostgreSQL profiles with mode `0400` or `0600`. The caller owns the installer profile. Service preparation and activation use root-owned profiles and protected paths.

| Installer field | Purpose |
| --- | --- |
| `schema` | Use `1`. |
| `install_root` | Absolute destination for immutable releases and the active-generation pointer. |
| `artifact_dir` | Absolute directory holding locally built, reviewed payloads. |
| `source_dir` | Absolute directory for the selected, verified GitHub downloads. |
| `sources` | Selected basenames in [sources.lock.json](sources.lock.json). |
| `release` | Release identifier, for example `0.85.1-ha.1`. |
| `payloads` | Map relative destinations under `bin/` and `share/` to relative paths in `artifact_dir`, exact SHA-256 digests and `executable` or `data` modes. The server payload is `bin/netbird-server`. Executables use Linux amd64 ELF. |
| `postgresql` | Absolute path to the private PostgreSQL preflight profile. |
| `runtime` | Absolute path to the private activation profile used by `activate` and `recover`. |

Keep `install_root`, `artifact_dir` and `source_dir` disjoint. When you select NetBird in the service profile, use the same PostgreSQL preflight profile that the installer checks. Set the database credentials and connection settings in the actual Combined or Management service configuration. The preflight profile references the root-owned `/etc/netbird-ha/postgresql.pgpass`. Management may use its own `/etc/netbird-ha/secrets/postgresql.pgpass`, readable only by the service user. The two files can carry the same database credentials with separate ownership. [Database role and connection settings](../../docs/IDENTITY_CUTOVER.md#database-and-trust)

For a remote PostgreSQL server, point `sslrootcert` in the private preflight profile at the public PostgreSQL CA, and use `sslmode: "verify-full"`. Configure the same certificate and hostname verification in the application DSNs. Verify the runtime Management and activity sessions after activation. [Remote TLS profiles](../../docs/IDENTITY_CUTOVER.md#database-and-trust)

## Protected files and service ownership

These paths use the example installation root `/opt/netbird-ha`. The input paths under `/etc/netbird-ha` are operator-managed. The preparer writes the effective unit files under `/etc/systemd/system` and the effective service configurations under `/opt/netbird-ha/service-config`. It copies each selected service's main configuration and leaves any paths referenced inside that file for the operator to provision. Use canonical absolute paths for protected inputs.

| Input or destination | Ownership and mode | What reads it |
| --- | --- | --- |
| `/etc/netbird-ha/install.json`, `/etc/netbird-ha/runtime.json`, `/etc/netbird-ha/services.json`, `/etc/netbird-ha/postgresql.json` | `root:root`, `0400` or `0600` | Root-owned installer or service preparer. The runtime profile describes listeners and activation order. The PostgreSQL profile describes the preflight connection and database roles. |
| `/etc/netbird-ha/postgresql.pgpass` | `root:root`, `0600` | The prerequisite check's `psql` process. |
| `/etc/netbird-ha/postgresql-ca.pem` | `root:root`, `0644` for this public PEM trust certificate. Keep its parent path under root control. | The `sslrootcert` path in the PostgreSQL prerequisite profile and in each service DSN for remote connections. Each service account needs read access and directory traversal. |
| `/etc/netbird-ha/server.yaml` → `/opt/netbird-ha/service-config/netbird.conf` | Source `root:root` `0600`, installed copy `root:nbha-server` `0640` | `services.netbird` selects the source. The Combined unit reads the installed copy. Keep the relay secret and datastore encryption key protected here if configured inline. |
| `/etc/netbird-ha/secrets/management-ha.yaml` and its DSN, Redis URL and passfile references | `nbha-server:nbha-server`, `0400` or `0600` for the YAML and one-line credential files. Use `0600` for the application's PostgreSQL passfile. | Select the HA profile with `server.managementHAConfigFile`. Its `postgresDSNFile`, `eventPostgresDSNFile`, optional dedicated store files and `redisURLFile` reference the actual connection settings. |
| `/etc/netbird-ha/secrets/signal-ha.yaml`, Redis password and Signal envelope key | `nbha-server:nbha-server`, `0400` or `0600` | Select the Combined profile with `server.signalHAConfigFile`. Its `redisPasswordFile`, `signingKeyFile`, and optional Redis TLS client `tlsKeyFile` point to separately protected files. |
| `/etc/netbird-ha/redis.conf` → `/opt/netbird-ha/service-config/redis.conf` and optional `/etc/netbird-ha/redis/users.acl` | Source `root:root` `0600`, installed copy `root:nbha-redis` `0640`. Give the optional ACL file and TLS private key to `nbha-redis` with `0600`. | The Redis unit reads the installed configuration. Set `aclfile` to the external file's absolute path when using Redis ACLs. The Management URL and Signal password files carry their own client credentials. |
| `/etc/netbird-ha/coturn.conf` → `/opt/netbird-ha/service-config/coturn.conf` and `/etc/netbird-ha/secrets/turn.yaml` and `turn.secret` | Source `root:root` `0600`, installed copy `root:nbha-coturn` `0640`. Keep the Management settings and separate copy of the TURN secret `nbha-server:nbha-server` `0400` or `0600`. | Coturn reads `static-auth-secret` from its protected configuration. Combined selects the TURN YAML with `server.turnConfigFile`. Its `secretFile` contains the same TURN secret for credential issuance. |
| `/etc/netbird-ha/secrets/management-signing.pem` and a standalone Relay legacy authentication file | Management signing PEM `nbha-server:nbha-server` `0600`. Give any Relay legacy secret only to that Relay process's service account with `0400` or `0600`. | `server.peerAuth.signingKeyFile` selects Management's Ed25519 signing key. Standalone Signal and Relay receive its public verification key. A standalone Relay configured for legacy authentication accepts a different, one-line secret through `--auth-secret-file`. |
| `/etc/netbird-ha/certs/fullchain.pem` and `private.pem` → `/opt/netbird-ha/service-config/traefik.tls.pem` | Root-owned certificate `0644`, input key `0400` or `0600`, generated bundle `root:nbha-traefik` `0640` | The top-level edge profile selects the source certificate and key. The preparer validates the pair and writes the bundle, `traefik.yml` and `traefik.routes.yml` with `root:nbha-traefik` ownership and group-read access. |
| `/etc/netbird-ha/trust/issuer.pem` | Root-owned `0644` PEM, directory `0755`, no symlinks or writable parents. | Management reads the CA for the HTTPS publication host. This file contains public trust only. |
| `/etc/netbird-ha/secrets/management.dsn`, `events.dsn`, `management.redis` | Service-owned `0600`, parent `0700` owned by that service UID. | Single-line connection strings referenced by [management-ha.example.yaml](management-ha.example.yaml). Use separate per-service copies. |
| `/root/netbird-cutover/` | Root-only `0700` directory. Plan JSON, DSN and approvals `0600`. | Offline principal migration. Keep approvals and the inventory separate from installation payloads. |
| `/etc/netbird-portal/portal.json` | Root-owned `0644` in `0755` root-owned directory. | [Native client trust](../../client/PORTAL.md) contains public configuration only. |
| `/etc/netbird-ha/dashboard.json` and `/opt/netbird-ha/dashboard/out` | Root-owned public JSON `0644`. Give the DynamicUser service read access to the static files and search permission on the parent directories. | A separately installed Dashboard unit reads public origins, public portal settings and static assets. Keep application passwords and signing keys in their protected service files. |

The standard Combined, Redis, coturn and Traefik units run under the indicated dedicated users and groups. For independently deployed Management, Signal or Relay, use the account named by its own unit and grant it equivalent access only to its own input files. Place public CA certificates in root-controlled paths readable by the relevant service. Give each service account search permission on every parent directory it needs to traverse. A root-owned `0750` subdirectory assigned to that service's group provides a private path. A public Dashboard JSON needs traversable ancestors, such as a root-owned `/etc/netbird-ha` directory with mode `0755`, while private inputs remain protected at the file or service subdirectory.

The installer maps `current` to `releases/<release>` for executables and immutable public payload data. The root-owned `service-config` has mode `0711` so services can read their named files through it and only root can list or modify the directory. The `service-state` parent is root-owned `0755`, and each service's writable child is mode `0700` owned by that service. Configure Combined's `server.dataDir` inside `/opt/netbird-ha/service-state/netbird`. The Redis unit points its data directory at `/opt/netbird-ha/service-state/redis`. Keep database storage, credentials and keys outside versioned payloads.

## Download pinned sources

Use `fetch` before compiling the source-dependent payloads. The installer accepts only the URLs, allowed HTTPS redirects, sizes and SHA-256 digests recorded or expected for the pinned GitHub inputs. It verifies each selected file before placing it in `source_dir`. Build the server and any optional native dependencies from the verified source and record their binary digests before installation. [Build commands](../../docs/BUILD_DEPLOY.md)

```sh
install -d -m 0700 "$HOME/.config/netbird-ha"
sudo install -d -m 0700 -o "$(id -un)" -g "$(id -gn)" /srv/netbird-ha-sources /srv/netbird-ha-build
```

Save the following source-only profile as `$HOME/.config/netbird-ha/sources.json` with mode `0600` before running `fetch` as the build user. This profile selects the Go-Redis source pin used in the full installer example. Add Redis, coturn or Traefik source names when building those native payloads.

```json
{
  "schema": 1,
  "install_root": "/opt/netbird-ha",
  "artifact_dir": "/srv/netbird-ha-build",
  "source_dir": "/srv/netbird-ha-sources",
  "release": "0.85.1-ha.1",
  "sources": ["go-redis-9.24.1.zip"]
}
```

```sh
python3 infrastructure_files/native/install.py --config "$HOME/.config/netbird-ha/sources.json" fetch
```

Use the same protected download location and selected sources in the full installer profile. `check`, `dry-run` and `prepare` verify these downloads alongside the release and database inputs.

## Prepare and activate

```sh
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json check
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json dry-run
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json prepare
sudo python3 infrastructure_files/native/services.py --profile /etc/netbird-ha/services.json check
sudo python3 infrastructure_files/native/services.py --profile /etc/netbird-ha/services.json prepare
```

Once the NetBird user exists, copy the application credentials from a protected operator-controlled file. The example gives `nbha-server` access to the application passfile only. Replace the source path with the real credential file, and repeat the protected-copy pattern for any runtime profile or secret file the service references.

```sh
sudo install -d -o root -g nbha-server -m 0750 /etc/netbird-ha/secrets
sudo install -o nbha-server -g nbha-server -m 0600 \
  /root/netbird-inputs/application.pgpass /etc/netbird-ha/secrets/postgresql.pgpass
sudo -u nbha-server test -r /etc/netbird-ha/secrets/postgresql.pgpass
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json activate
```

The preflight connects using each declared database login. It checks server version, writable operation, UTF-8, `READ COMMITTED`, the SCRAM password-encryption setting, the expected database and identity, and the role's privileges. Keep the PostgreSQL profiles on stable protected paths before running these commands.

`check` and `dry-run` verify inputs without modifying files or services. Installer `prepare` creates an immutable release generation. Reuse an existing identifier only when its payload bytes and modes match. Service `prepare` creates the unprivileged service users and writes units and protected configuration for the selected native services.

Order local services before the units that consume them. Declare the bound ports and a readiness check on a concrete local address for each unit. An HTTP readiness check requires a successful response from its path. A TCP check verifies an accepted connection. Keep the PostgreSQL lifecycle under the database operator and leave it out of NetBird's list of activation units.

After `activate`, verify authenticated application access through the intended route. Enable the selected units separately for boot persistence and verify startup order after reboot. For an optional public edge, provide the pinned Traefik payload and root-owned certificate and key inputs in the [edge profile](edge.example.json). Place Traefik after its local backends, probe its private `/ping` endpoint and verify the routed HTTPS application separately. [Edge configuration](../../docs/ha-parity/stage06-edge.md)

## Recover an interrupted activation

Use the same protected profiles before preparing another release.

```sh
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json recover
```

Recovery retains a committed release when the active pointer and committed metadata agree. A repeat activation of the same release and runtime settings commits when its activation journal disappears. An earlier interruption restores the prior release and service set. A failed stop retains the journal and blocks a rollback pointer change until recovery succeeds.

For a maintenance cutover, quiesce writers and back up the Management, event and any separate access-log databases. Preserve the active release, protected configuration, datastore and signing keys, service metadata and the matching Redis authority. Recover release activation with the installer. Rehearse database restore on a clean, stopped system before reconnecting the previous application to restored stores. [Upgrade and rollback](../../docs/IDENTITY_CUTOVER.md#rollback-and-refusal)
