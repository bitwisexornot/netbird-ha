<!-- INSTALLER.md|infrastructure_files/native/INSTALLER.md|rev 4.0.0 -->

# Native installer for Debian and Ubuntu

Use Debian or Ubuntu amd64 with glibc, Python 3.11 or later, the distribution’s `python3-yaml` package for Combined preflight, systemd, trusted HTTPS certificates and the distribution's PostgreSQL client providing `/usr/bin/psql`. Install the distribution's OpenSSL command-line tool if you configure the Traefik edge. Install and configure PostgreSQL 17.11 or later on the database host before preparing NetBird. The database host can be local or remote. It retains its own service management, patching and backups. Provision writable PostgreSQL stores and least-privilege roles using the [PostgreSQL guide](../../docs/IDENTITY_CUTOVER.md#database-and-trust).

## Before activation

The Management installation uses exactly two preflight database records, `management` and `events`. Remove any old identity database entry from this profile and keep its backup offline. Both single-node and replicated service profiles must reference a protected Management HA YAML file. [Approve principal bindings and transition the deployment](../../docs/IDENTITY_CUTOVER.md) before the first start. Install the TLS gateway and matching browser export as described in the [Dashboard guide](dashboard/README.md). Runtime readiness is the exact anonymous `GET /api/health/management` route. It returns 204 and exposes no account status.

Use a canonical IP and port for each listener. The [Combined example](../../combined/config.yaml.example), [local activation inventory](runtime.example.json) and [edge backend](edge.example.json) share one loopback address. The UDP STUN port binds to the Combined service IP. Metrics always bind to IPv4 loopback. When changing an address, update each affected inventory and route before activation. No secondary Management socket opens automatically.

For a directly connected Linux pair, commission the [endpoint projection](../../management/server/authority/endpoint_policy.sql) under the migration owner **before** signing the profile. Set `endpointPolicy` to `1` on both arms and require matching enrolled clients. The projection commits one full map for each stream, followed by authenticated installation receipts and bounded policy refreshes. Keep routed traffic outside this profile. Omit this optional field when the site lacks a qualified enforcement path. Do not enter an explicit zero.

## Prepare the profiles

Copy [install.example.json](install.example.json), [runtime.example.json](runtime.example.json), and [postgresql.example.json](postgresql.example.json) to a protected location. Prepare a separate, private service profile. For a local Combined unit, use the following structure.

```json
{
  "schema": 1,
  "install_root": "/opt/netbird-ha",
  "postgresql": "/etc/netbird-ha/postgresql.json",
  "deployment": "/etc/netbird-ha/deployment.json",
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
| `release` | Release identifier, for example `4.0.0`. |
| `payloads` | Map relative destinations under `bin/` and `share/` to relative paths in `artifact_dir`, exact SHA-256 digests and `executable` or `data` modes. The server payload is `bin/netbird-server`. Executables use Linux amd64 ELF. |
| `postgresql` | Absolute path to the private PostgreSQL preflight profile. |
| `tools` | Optional unique list of reviewed executable names in `bin/`. An entry requires its own pinned executable payload for installation. |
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
| `/etc/netbird-ha/secrets/management-signing.pem` | `nbha-server:nbha-server`, `0400` or `0600` | Provision the same Ed25519 PKCS#8 PEM on all Combined replicas before enabling [Signal HA](../../docs/ha-parity/stage04-signal-configuration.md). Set `server.peerAuth.required` to `true`, set `server.peerAuth.signingKeyFile` to this absolute path and omit `server.authSecret` for local Relay. Standalone Signal and Relay use the public verification key and require peer proofs. Keep the private key out of those services. |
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
  "release": "2.1.0",
  "sources": ["go-redis-9.24.1.zip"]
}
```

```sh
python3 infrastructure_files/native/install.py --config "$HOME/.config/netbird-ha/sources.json" fetch
```

Use the same protected download location and selected sources in the full installer profile. `check`, `dry-run` and `prepare` verify these downloads alongside the release and database inputs.

## Optional tools and protected services

Build the selected [release programs](../../docs/BUILD_DEPLOY.md) from one reviewed checkout. The [inventory template](install-tools.example.json) enumerates every optional program. Remove names that the host does not require. Run `inventory` as the build user with a private copy of the template. This reads `artifact_dir/bin/<name>` and `bin/netbird-server` and prints candidate payloads to standard output. It never installs or starts a component. Compare the hashes against the review records from a separate build before adding the approved `payloads` and matching `tools` array to your private installer profile. Keep the chosen GitHub source entries and both the PostgreSQL and runtime profiles in that final file.

```sh
install -m 0600 infrastructure_files/native/install-tools.example.json "$HOME/.config/netbird-ha/inventory.json"
python3 infrastructure_files/native/install.py --config "$HOME/.config/netbird-ha/inventory.json" inventory
```

With a nonempty `tools` list the installer checks ELF architecture and expected payload hashes. Activation compares the entire installed file inventory with the approved payloads. The server-only profile remains available. Keep `principal-migrate`, `identity-cutover`, `authority-upgrade` and `authority-maintain` in offline operator custody. Neither the offline workflows nor `credential-agent`, the native client or the Dashboard are launched by the installer. The credential agent belongs on a separately commissioned host. Copy its reviewed executable directly to that host without provisioning a Management release.

### Commission a deployment

1. Keep the new services stopped, including all copies on another replica. Prepare a signed backup and the preflight PostgreSQL profile. Complete the [principal and HA transition](../../docs/IDENTITY_CUTOVER.md) and follow the [issuer-state runbook](../../docs/ISSUER_STATE.md) for offline upgrade, reader bootstrap, reader health and recovery. The generic installer only verifies the two application databases. It does not create roles or authorize a new identity generation.
2. Start with [deployment.example.json](deployment.example.json). Replace **every** placeholder using independently approved digests, UUIDs and the key-publication floor. The `publicSHA256` must cover the exact Go-encoded public profile. Redeploying an older public or private profile can strand the authority state. The private `resourceFile` and `credentialFile` references are optional. Add the corresponding `resourceSHA256` and `credentialSHA256` computed over the exact bytes of each referenced file. Keep secret material in separate files owned by the process that actually uses it.
   For colocated nodes follow [placement commissioning](placement.md). Set `placementFile`, `placementSHA256` and `placementWitness` together. The preparer validates the allocation digest and adds `SupplementaryGroups=netbird-placement` to Management and the configured credential gateways. Use `root:netbird-placement 0640` for each published file. The initial cold preparation can precede the first witness. A missing or expired witness blocks runtime admission.
3. Use [services-v2.example.json](services-v2.example.json). Root controls each JSON or YAML source, mode `0400` or `0600`. The NetBird service requires a `deployment` sidecar. With that input the preparer checks a direct Combined YAML value and copies the reviewed input to `/opt/netbird-ha/service-config/deployment.json` as `root:nbha-server 0640`. Include the following values in the complete [Combined configuration](../../combined/config.yaml.example). The preparer checks the listener inventory, exact public profile digest, CA and PostgreSQL selection before writing accounts or service files. YAML aliases and duplicate keys are refused. Adapt the absolute path for a custom root.

   ```yaml
   server:
     deploymentFile: /opt/netbird-ha/service-config/deployment.json
     listenAddress: "127.0.0.1:18080"
     healthcheckAddress: "127.0.0.1:19000"
   ```

   For independent Management JSON set `DeploymentFile` to its own protected, service-readable copy. The Combined unit preparer handles Combined YAML. Both launch paths require the exact approved public identity configuration. A profile without this sidecar cannot commission the new services by itself. Preserve the deployment reference in every later release. Set a canonical literal unicast IP address and decimal port for Management and Combined Relay health. Wildcard bindings fail before service startup. Both server variants expose metrics only on `127.0.0.1`. Use a local collector. Remove the retired legacy Management port switch from the unit command. There is no secondary Management listener.
4. Prepare only the optional service names appropriate to this host, as additional entries of `services`. Review the generated units and owner permissions. The preparer creates accounts and writes configurations and units during `prepare`. It performs no initial synchronization, duty import, machine enrollment or grant approval.

| Service key | User and effective configuration | Scope |
| --- | --- | --- |
| `issuer-cli`, `issuer-dashboard`, `issuer-resource-<name>` | `nbha-<key>` owns `service-config/<key>.conf`, mode `0600` | `issuer-sync --action run` for one exact audience per unit. Each named resource reader has an independent service UID, protected credentials, stream and live readiness check. |
| `credential-machine`, `credential-setup`, `credential-pat` | `root:nbha-<key> 0640` on `service-config/<key>.conf`, containing the same protected deployment bytes | `credential-gateway` runs only its own family. No import flag is set. Supply the deployment JSON as each service's source. |
| `proxy` | `root:nbha-proxy 0640` on `service-config/proxy.conf` | A separate [private proxy profile](../../proxy/README.md) supplies its cluster and TLS pins. Keep it out of the Management and edge profile. The listener binds only the approved WireGuard device and address. Its health probe binds loopback `18446`. Preparation also emits the restricted `netbird-ha-roster.service` helper, required by this unit. Install both `netbird-proxy` and `netbird-roster` for this role. |

5. Keep reader keys and DSN files `0600` under the corresponding reader UID, with reader floor file `0640 root:<reader-group>`. A reader uses its own database role. Follow the [reader instructions](../../management/tools/issuer-sync/README.md) before enabling `run`. In particular, Unix peer authentication requires a dedicated protected PostgreSQL socket directory below `/run`. A group-writable default socket directory fails the reader's custody checks. Keep production network connections at verified TLS.
6. For a credential gateway, provision `nbha-credentials` as a system group before preparing services. Give it only read access to the common enrollment index, paired verification files and any referenced public resource policy, mode `0640 root:nbha-credentials`. The service preparer adds that supplementary group to the relevant units. Put each duty under `/etc/netbird-ha/credentials/<family>/` as `0600`, owned by `nbha-credential-<family>`, with service-specific access to its private keys and runtime DSN. Keep offline importer credentials off gateway hosts. Review credential authorization and revocation independently for each family.
7. Keep the optional units outside the automatic activation profile until independently qualified. Install the candidate generation and prepare service definitions while traffic is closed. Perform offline operations using absolute, reviewed generation paths. Publish the matching generation, explicitly start the required readers after initialization and confirm the live acknowledged heads. Do not expose an endpoint until its trust and failure tests pass. Unit names follow `netbird-ha-<key>.service` for these optional services. A reader has no HTTP readiness socket. Use its authenticated stream evidence, never an unrelated open port. A systemd reload does not disable a previously enabled unit. Disable obsolete units before cutover.

When rolling back, stop the affected gateways and readers before restoring a generation. Recover the coordinated database, authority, configuration and service set under the issuer-state runbook. Never downgrade the recorded key floor, journal or revocation cursor. A binary pointer rollback cannot undo a committed authorization operation.

### Isolated installer checks

Inside a disposable Debian Trixie QEMU guest, copy the native source directory and run `sudo python3 -B infrastructure_files/native/test_deployment_tools.py -v`. The tests use temporary synthetic profiles under `/root` and a harmless system ELF fixture. They check input hashes, executable substitution, unknown and missing components, role-specific rendering, swapped stream identifiers and changed deployment references without starting a service. Follow this with a rehearsal against the site's approved candidate binaries and isolated PostgreSQL copy.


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

Order local services before the units that consume them. Declare the bound ports and a readiness check on a concrete local address for each TCP service. For issuer workers, use the [portless readiness example](runtime-readers.example.json). The worker must own the expected stream and maintain an acknowledged live head. For `netbird-ha-roster.service`, declare `"ports":[]` and `"readiness":{"kind":"roster"}` to check the peer credentials of its local socket. These checks accept no arbitrary commands. Run `resource-client` and `resource-status` separately under restricted operator identities. An HTTP readiness check requires a successful response from its path. A TCP check verifies an accepted connection. Keep the PostgreSQL lifecycle under the database operator and leave it out of NetBird's list of activation units.

After `activate`, verify authenticated application access through the intended route. Enable the selected units separately for boot persistence and verify startup order after reboot. For an optional public edge, provide the pinned Traefik payload and root-owned certificate and key inputs in the [edge profile](edge.example.json). Place Traefik after its local backends, probe its private `/ping` endpoint and verify the routed HTTPS application separately. [Edge configuration](../../docs/ha-parity/stage06-edge.md)

## Recover an interrupted activation

Use the same protected profiles before preparing another release.

```sh
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json recover
```

Recovery retains a committed release when the active pointer and committed metadata agree. A repeat activation of the same release and runtime settings commits when its activation journal disappears. An earlier interruption restores the prior release and service set. A failed stop retains the journal and blocks a rollback pointer change until recovery succeeds.

For a maintenance cutover, quiesce writers and back up the Management, event and any separate access-log databases. Preserve the active release, protected configuration, datastore and signing keys, service metadata and the matching Redis authority. Recover release activation with the installer. Rehearse database restore on a clean, stopped system before reconnecting the previous application to restored stores. [Upgrade and rollback](../../docs/IDENTITY_CUTOVER.md#rollback-and-refusal)

## Resource reader instances

The reader suffix must exactly match its audience suffix. For example, use `issuer-resource-sales` with `netbird-proxy-sales` on all replicas, including reader-only hosts. Before upgrading, compare existing reader names, issuer identities, stream IDs and audiences with the signed inventory. A mismatched or unsupported name requires a fenced migration of the affected role and its approved configuration. Re-enroll changed signed scopes and preserve the withdrawal history. Do not rename or edit signed records in place.

Create one `issuer-resource-<name>` service per integrated resource. Start the name with a lowercase ASCII letter and use up to nine additional lowercase letters or digits. Choose a stable label, such as `docs` or `help`. The earlier singleton name is invalid. Retire it under a writer fence and confirm its database lock has been released. Never run the old and new readers concurrently.

Supply a separate root-protected source JSON for each service. Follow the [private reader instructions](../../management/tools/issuer-sync/README.md) for the exact schema, issuer floor, role OID binding and mTLS files. Use one PostgreSQL login per stream. The profile preparer verifies distinct canonical stream IDs, audiences, client pins, DSN files, keys, certificates and floors. Give each resource a dedicated signed endpoint, public signing key and TLS destination. A deployment with local resource readers must include all integrated resources in the digest-pinned `resourceFile`. Replicas share a reader only when the resource, audience, stream, epoch, origin and backend agree. Management separately enforces the full policy including route, key and proxy bindings. Separate reader-only hosts must reconcile their scopes against the approved inventory before activation.

For an instance named `docs`, the resulting unit is `netbird-ha-issuer-resource-docs.service`. The service UID is `nbha-issuer-resource-docs`. Its service configuration is `/opt/netbird-ha/service-config/issuer-resource-docs.conf` and its state directory is `/opt/netbird-ha/service-state/issuer-resource-docs`. Each unit requires `"ports":[]` and `"readiness":{"kind":"issuer"}`. Validation checks the running process, actual binary and configuration path before invoking the restricted readiness probe as the service UID. A passing CLI or Dashboard probe cannot substitute for a resource reader.

## Private management tools

MCP enrollment is optional. Keep the public portal, CLI, Traefik and peer listeners separate. The only tool route is `POST /api/mcp` on a **dedicated private TLS 1.3 listener**. End-to-end client authentication requires the original peer certificate at Management. Do not forward this route through the public gateway. The owner-only [Dashboard settings](dashboard/README.md) use authenticated `GET` and `POST /api/mcp-admin` and cannot exchange a human credential for tool access.

1. With traffic fenced, preserve a coordinated PostgreSQL, configuration, deployment and floor backup. Verify the release hashes, [protocol](../../docs/MCP.md), tool inventory and signed public profile independently. Build `mcp-bridge` with the other [native tools](../../docs/BUILD_DEPLOY.md). Never provision an issuer signing secret here.
2. Run [mcp_suspensions.sql](../../management/internals/server/mcp_suspensions.sql) **once** as the independent migration owner in the Management authority database. Grant only `SELECT, INSERT` on `public.mcp_suspensions` to the runtime login. Keep ownership, schema creation and alteration, deletion, update, truncation, role changes and privilege delegation away from it. Check the real primary, backup and replica promotion procedures before admission. If the primary, table or access is absent, tools fail closed.
3. Create a locked service user `nbha-mcp` with a dedicated group of the same name and a separate non-root group `nbha-delivery`. Grant group membership only to `nbha-mcp` and `nbha-server`. Record the actual receiver UID with `id -u nbha-mcp`. The value `1740` in the sample is illustrative. Restart both services after group changes.
4. Prepare the protected files below on each arm. Examples contain non-working placeholders. Replace every address, identity and digest with the independently approved value. Use real, normalized absolute paths with trusted root-owned ancestors. Avoid links and group or world writable parents. Keep private material out of release payloads and activation logs.
5. Record the SHA-256 of the exact signed profile bytes and its signed epoch in the protected deployment as `mcpSHA256` and `mcpEpoch`. Both service trust documents use `profileSHA256` and `epoch` for the matching values. Use a positive integer epoch at least `minimumEpoch`. The installer checks both commitments and refuses to replace an installed pair with a lower epoch, the same epoch for a different digest or a different epoch for identical bytes. A replacement profile must name its predecessor and strictly advance the epoch. Set `mcpConfigFile: /etc/netbird-ha/mcp/listener.json` in the existing Management HA YAML. Reconcile the resulting deployment digest under the normal approved transition before restart. For an uncommissioned installation omit the two deployment fields and the HA listener path. A missing commitment or a digest-only configuration cannot commission the feature. Preserve the complete pair across unrelated upgrades.
6. Install the [receiver unit](systemd/netbird-ha-mcp-bridge.service) as `/etc/systemd/system/netbird-ha-mcp-bridge.service`, `root:root 0644`. Adjust paths together if the install root differs. Keep it disabled until both arms and the independent sender are ready. Start the receiver first on each private interface. Permit the enrolled sender alone. Check the exact arm, host, certificate, catalog digest, durable floor and live signed state. Use separate TLS identities for provider delivery and tool requests. Require a fresh state every five seconds and close on expiry. A successful TCP probe alone never establishes readiness.
7. Before opening tool ingress, confirm direct client mTLS and rejection of public browser tokens. Exercise both arms and verify the owner can inspect only the intended account. The account stop is one-way. Recover only after fencing all replicas, preserving the original receipt and independently approving a new enrollment. There is no automatic resume or browser delete operation. Keep the stop in effect on restore. A site lacking an approved recovery procedure should leave ingress closed.

| Location | Custody and content |
| --- | --- |
| `/etc/netbird-ha/mcp/` | `root:nbha-server 0750`. Install [listener.json](mcp-listener.example.json), [trust.json](mcp-trust.example.json), `profile.signed`, `listener.pem`, `listener.key` and `client-ca.pem` as `nbha-server:nbha-server 0600`. Use the private per-arm IP. The DNS origin must match the approved profile, TLS name and explicit port. |
| `/etc/netbird-ha/mcp-delivery/` | `root:nbha-mcp 0750`. Install [receiver.json](mcp-receiver.example.json), `sender-ca.pem`, `receiver.pem`, `receiver.key`, a second `trust.json` and identical `profile.signed` bytes as `nbha-mcp:nbha-mcp 0600`. Select arm `A` or `B`, an independent port, the approved host and the sender certificate DER SHA-256. In the receiver trust file change `profileFile` to `/etc/netbird-ha/mcp-delivery/profile.signed` and `ledgerDir` to `/var/lib/netbird-ha-mcp/ledger`. |
| `/var/lib/netbird-ha-mcp/` | `root:root 0755`. Set `feed/` to `nbha-mcp:nbha-delivery 2750`. The setgid bit is required. Both trust files must name the same `stateFile` and actual `stateWriterUID`. The receiver atomically publishes `feed/state` as `nbha-mcp:nbha-delivery 0640`. Management must have read access only. |
| `/var/lib/netbird-ha-mcp/ledger/` and `/opt/netbird-ha/service-state/netbird/mcp-ledger/` | Independent receiver and Management directories, each `0700` owned by its service UID. At original commissioning only, install a separate `floor` file `0600` owned by that UID in each directory. It initially contains exactly the 64 lowercase hexadecimal characters of the signed profile digest, without newline. Once advanced it holds the last checked signed snapshot. Never recreate a lost floor from the bootstrap value. |

Rollback requires fencing tools and delivery on both arms first. Restore only a coherent independently verified database, identity, configuration and binary set. Retain the highest trusted floors, withdrawals and suspension records. Missing monotonic evidence requires an offline recovery ceremony. Keep the ingress firewall closed until both arms pass qualification again.
