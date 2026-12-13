<!-- stage03-postgresql.md|docs/ha-parity/stage03-postgresql.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Native PostgreSQL deployment

The native service preparer accepts the supplied local amd64 package `postgresql-17-root` at version `17.11-1+root1.0.0`. Its SHA-256 is `50f0d04cad968f16506be802a4d0f958b002bcfb14b997e1b596eccee900c408`. A root-owned private service profile selects the local package path and the set of databases. The preparer verifies the exact package bytes and control metadata, then stages its `opt/postgresql/17-root` payload in the installation root. The byte-identical Debian copyright notice is stored at `INSTALL_ROOT/postgresql/17-root/COPYRIGHT` and verified with the rest of the payload on repeat preparation. It runs no package maintainer scripts. The package's root systemd unit stays inactive, and the fork-owned unit conflicts with it. Debian 13 amd64 needs the locally staged runtime prerequisites, including `libicu76`. A system without the required ABI fails the version probe before the cluster is initialized.

## Service profile

Run the service preparer in the guest after creating the root-owned installation directory with mode `0755`. The following profile uses loopback and a non-default port. Use an absolute path under root-controlled directories for every input. Protect the profile and the source service configuration files with mode `0600`. The optional `services` map accepts `netbird`, `redis`, `coturn` and `traefik`. Select only the units this host will activate.

```json
{
  "schema": 1,
  "install_root": "/opt/netbird-ha",
  "services": {
    "netbird": "/etc/netbird-ha-input/server.yaml",
    "redis": "/etc/netbird-ha-input/redis.conf"
  },
  "postgresql": {
    "package": "/var/cache/netbird-ha-input/postgresql-17-root_17.11-1+root1.0.0_amd64.deb",
    "listen_address": "127.0.0.1",
    "port": 55432,
    "databases": ["netbird", "netbird_auth", "netbird_events"]
  }
}
```

```sh
python3 infrastructure_files/native/services.py --profile /etc/netbird-ha-input/services.json check
python3 infrastructure_files/native/services.py --profile /etc/netbird-ha-input/services.json prepare
```

`check` verifies the selected profile and local package digest. `prepare` installs the fork-owned systemd units, checks the PostgreSQL runtime and initializes an empty cluster. Preparation does not start services. Use the installer activation profile to manage ordered startup and configured readiness. Select PostgreSQL alone for its first activation when the application will use its databases. After PostgreSQL becomes ready, provision the roles before starting a PostgreSQL-backed Management instance.

```sh
python3 infrastructure_files/native/services.py --profile /etc/netbird-ha-input/services.json provision
```

The native units use the immutable generation selected by `INSTALL_ROOT/current` for NetBird, Redis, coturn and Traefik. Application configuration is copied to `INSTALL_ROOT/service-config` with root ownership and service-group read access. Place writable application data in the corresponding directory under `INSTALL_ROOT/service-state`, such as `INSTALL_ROOT/service-state/netbird`. Use absolute paths for referenced certificates, keys and other files. The secrets and database data remain outside versioned releases. PostgreSQL uses `INSTALL_ROOT/service-state/postgresql/data` and listens at the explicitly supplied IPv4 loopback address. Its socket directory is `/run/netbird-ha-postgresql`, with mode `0700`. The OS account `nbha-postgres` can use peer authentication there as the database administrator. Application accounts can use SCRAM over the selected loopback TCP endpoint.

`prepare` refuses to replace the configuration or unit definition of a running service. Use a maintenance window to change protected service settings. Repeat preparation with identical settings remains supported while services are active.

## Application database identity

| Application storage | Database | Login and owner | Combined configuration |
|---|---|---|---|
| Management and primary network-map data | `netbird` | `netbird_main` | `server.store` |
| Embedded Dex authentication | `netbird_auth` | `netbird_auth` | `server.authStore` |
| Activity and audit events | `netbird_events` | `netbird_events` | `server.activityStore` |

Each role is a non-superuser and has neither database creation nor role administration rights. The role owns its database so the relevant application can run its schema migrations. The preparer verifies role flags and database ownership on every provisioning run. It refuses incompatible or unmanaged existing state, retains its generated credentials, and checks that each selected role can authenticate and read the server version. It revokes public database access. An incomplete bootstrap can be rerun against the same profile. Existing database credentials do not rotate implicitly.

The preparer writes the root-only credentials to `INSTALL_ROOT/service-config/postgresql-secrets.json` and a private `postgresql.pgpass` for the `nbha-server` account. The Management PostgreSQL DSN can reference the passfile directly. For example, put the following connection string in the protected combined YAML under `server.store.dsn` and set its engine to `postgres`.

```text
host=127.0.0.1 port=55432 dbname=netbird user=netbird_main passfile=/opt/netbird-ha/service-config/postgresql.pgpass sslmode=disable
```

For activity storage, set `server.activityStore.engine` to `postgres` and use its database and role. Embedded Dex accepts the password from its DSN. Supply that DSN through the restricted configuration file, using the generated `netbird_auth` credential. Preserve the datastore encryption key and the IdP issuer in that file across replacements. If you enable Redis for the application cache, supply its URL using the protected file named by `server.cacheRedisURLFile`. For standalone Management, see the corresponding Management JSON settings.

The main database is the default network-map data source. The optional network-map read replica is a separately managed PostgreSQL replica. The installer does not provision replication or expose this PostgreSQL unit beyond loopback. A remote PostgreSQL deployment requires explicit TLS, service identities, access policy, and the later native topology qualification.

## Existing installations and recovery

1. Inventory the existing Management engine and the separate auth, event and access-log stores. Record versions, database and role ownership, issuer and encryption-key custody before planning the cutover.
2. Quiesce the old writers. Capture verified logical PostgreSQL backups for each database, including owner mapping, and keep the original binary and configuration. Preserve SQLite files with a consistent database backup. Retain a complete MySQL dump and the old runtime if the legacy deployment uses MySQL.
3. For an existing PostgreSQL installation, rehearse restoring into the new managed cluster with explicit role/owner mapping. Confirm restore coverage for Management state, Dex and events before letting an upgraded process write. A filesystem copy of another existing cluster is outside automatic provisioning.
4. The NetBird 0.85.1 store supports PostgreSQL and SQLite. A MySQL dump is not a PostgreSQL restore input. For MySQL, use a separately reviewed offline schema and data translation on disposable copies and validate constraints, JSON, dates, binary values, identity references and audit/event retention. If translation fails qualification, keep the old system serving from its original database.
5. Before cutover, verify account, peer, group, route and policy counts, then exercise existing client connection and policy behavior, and validate authentication and event history. Preserve keys and protected credentials in both the rehearsal and the rollback procedure.
6. Recover a failed release activation through the installer. A process binary rollback does not reverse database migrations. Where a schema change prevents the old binary from starting, restore the verified pre-upgrade backups to a clean database before restarting the old runtime. Keep failed data for diagnosis and measure the resulting data-loss window.

Stage 03 verifies the native service and installation path. Application data migration, multi-replica topology and release rollback with durable stores have their own later qualification stages.
