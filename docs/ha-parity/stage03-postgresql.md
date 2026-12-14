<!-- stage03-postgresql.md|docs/ha-parity/stage03-postgresql.md|rev 1.1.0 -->

# PostgreSQL prerequisites for NetBird HA

Install and start PostgreSQL 17.11 or later before running the native NetBird installer. Use the database host's supported package source or an existing managed service. On Debian or Ubuntu, verify the actual server version after package installation. The distribution's default PostgreSQL package can select a different major version. [PostgreSQL on Debian](https://www.postgresql.org/download/linux/debian/) · [PostgreSQL on Ubuntu](https://www.postgresql.org/download/linux/ubuntu/)

Use the writable primary, UTF-8 and the default `READ COMMITTED` isolation level. Preserve the database service and its storage independently of NetBird releases. The database administrator owns PostgreSQL installation, upgrades, role provisioning, TLS, backups and recovery. NetBird's installer requires the distribution's `psql` client on its own host.

## Listen and authenticate

Find the actual server files from the PostgreSQL administrator's `psql` session. A Debian or Ubuntu packaged cluster typically keeps its settings under `/etc/postgresql/<major>/<cluster>/`. The query also works for a custom cluster, where those paths may differ.

```sql
SHOW config_file;
SHOW hba_file;
SHOW data_directory;
```

Manage `postgresql.conf`, `pg_hba.conf`, the server's private TLS key and the database storage on the database host under its own PostgreSQL service account and packaging rules. The NetBird host holds the client trust certificate and protected connection profiles described below.

Set `password_encryption = 'scram-sha-256'` before assigning application passwords. Configure PostgreSQL to listen only on the private addresses needed by the application. For a remote server, enable TLS, supply a certificate matching the database hostname, and place per-database `hostssl` records for each allowed user and Management host before broader rules. Allow access through the private network and firewall only from the relevant hosts. Use numeric loopback addresses for an unencrypted same-host connection. [PostgreSQL authentication rules](https://www.postgresql.org/docs/17/auth-pg-hba-conf.html) · [Connection verification](https://www.postgresql.org/docs/17/libpq-ssl.html)

For example, the three records below admit a single application host at a documentation-only address. Substitute the real Management host address and repeat for any additional replicas.

```text
hostssl netbird        netbird_main    192.0.2.20/32 scram-sha-256
hostssl netbird_auth   netbird_auth    192.0.2.20/32 scram-sha-256
hostssl netbird_events netbird_events  192.0.2.20/32 scram-sha-256
```

Keep example records bounded to your actual deployment. For loopback-only connections at `127.0.0.1`, use `host` with the `127.0.0.1/32` source restriction and SCRAM. Apply configuration with the database host's standard service management. Verify the loaded authentication rules and check connections through the network path used by NetBird.

## Create databases and logins

The following example is for empty databases. Reuse and verify the existing roles and ownership when migrating a deployment. Run these commands through your PostgreSQL administrator's `psql` session. The `\password` commands prompt for distinct new passwords without placing plaintext in the SQL example.

```sql
SET password_encryption = 'scram-sha-256';

CREATE ROLE netbird_main LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE netbird_auth LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE netbird_events LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
\password netbird_main
\password netbird_auth
\password netbird_events

CREATE DATABASE netbird OWNER netbird_main TEMPLATE template0 ENCODING 'UTF8';
CREATE DATABASE netbird_auth OWNER netbird_auth TEMPLATE template0 ENCODING 'UTF8';
CREATE DATABASE netbird_events OWNER netbird_events TEMPLATE template0 ENCODING 'UTF8';

REVOKE ALL ON DATABASE netbird FROM PUBLIC;
REVOKE ALL ON DATABASE netbird_auth FROM PUBLIC;
REVOKE ALL ON DATABASE netbird_events FROM PUBLIC;
```

Each role owns its database in this example. An existing role may instead have the necessary migration grants and ownership on existing objects. Every login needs `USAGE` and `CREATE` in its active schema and the appropriate privileges on tables and other objects it manages. For a dedicated access-log store, create a fourth database and role on the same principle. [PostgreSQL role controls](https://www.postgresql.org/docs/17/sql-createrole.html)

| Application store | Database and role in the example | Combined settings |
| --- | --- | --- |
| Management and primary network-map data | `netbird` and `netbird_main` | `server.store` or the protected HA `postgresDSNFile` |
| Embedded Dex identity | `netbird_auth` and `netbird_auth` | `server.authStore` |
| Activity and audit events | `netbird_events` and `netbird_events` | `server.activityStore` or the protected HA `eventPostgresDSNFile` |
| Optional dedicated access logs | A separate database and role | `server.accessLogStore` or the protected HA `accessLogPostgresDSNFile` |

For standalone Management, configure `EmbeddedIdP.Storage` for the identity database and use the protected HA configuration entry point where applicable. Keep the issuer, datastore encryption key and identity settings stable on each replica. The optional network-map read replica has its own role and topology. The installer requires the writable authority for its primary checks. [Management HA configuration](stage05-management-ha.md)

## Verify the prerequisite

Create a private copy of [postgresql.example.json](../../infrastructure_files/native/postgresql.example.json). Set each declared database and user to the real service values. Select `sslmode: "verify-full"` and `sslrootcert` for a remote connection. A numeric loopback address can use `sslmode: "disable"` if both services share the host. Use the root-owned preflight password file `/etc/netbird-ha/postgresql.pgpass` in PostgreSQL's `hostname:port:database:username:password` format with mode `0600`. Use one exact record per store and escape colons or backslashes according to libpq. The private installer and service profiles refer to this PostgreSQL profile by absolute path. [PostgreSQL password file](https://www.postgresql.org/docs/17/libpq-pgpass.html) · [NetBird installer](../../infrastructure_files/native/INSTALLER.md)

Configure the actual application DSNs separately. Set `engine: postgres` for the stores in Combined. Management and event DSNs can use the protected passfile `/etc/netbird-ha/secrets/postgresql.pgpass`. After preparing the native service user, give it ownership of that file and apply mode `0600`. Keep the installer preflight passfile under root ownership. Embedded Dex uses the password in its protected DSN and interprets its own TLS options. Verify Dex's actual trust configuration and startup separately from the installer's `psql` checks. Keep runtime secrets out of release payloads, shell history and service logs. For example, a local Management DSN can contain the following settings.

```text
host=127.0.0.1 port=5432 dbname=netbird user=netbird_main passfile=/etc/netbird-ha/secrets/postgresql.pgpass sslmode=disable
```

The installer's preflight checks the authenticated role, server version, selected database, writable connection, effective isolation and encoding, SCRAM password setting, and privileges on the active schema. Run the application readiness and sign-in checks after activation to verify the service configuration.

## Maintain and restore

Keep security fixes current within the production PostgreSQL major version. Review database-driving application upgrades independently. Before a database migration, quiesce writers and retain verified PostgreSQL backups of every application store with the role and ownership mappings. Restore to clean validation databases and verify authenticated access, peer identity, policy, routes and audit history. The versioned release pointer and PostgreSQL schema are separate recovery boundaries. [Upgrade and restore](stage07-upgrade.md)
