<!-- stage03-postgresql.md|docs/ha-parity/stage03-postgresql.md|rev 1.2.0 -->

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

The following records admit an encrypted connection from a single application host at a documentation-only address and explicitly reject its plaintext connections. Substitute the real Management host address and repeat for any additional replicas.

```text
hostssl   netbird        netbird_main    192.0.2.20/32 scram-sha-256
hostssl   netbird_auth   netbird_auth    192.0.2.20/32 scram-sha-256
hostssl   netbird_events netbird_events  192.0.2.20/32 scram-sha-256
hostnossl netbird        netbird_main    192.0.2.20/32 reject
hostnossl netbird_auth   netbird_auth    192.0.2.20/32 reject
hostnossl netbird_events netbird_events  192.0.2.20/32 reject
```

Keep example records bounded to your actual deployment. For loopback-only connections at `127.0.0.1`, use `host` with the `127.0.0.1/32` source restriction and SCRAM. Apply configuration with the database host's standard service management. Verify the loaded authentication rules and check connections through the network path used by NetBird.

For remote TLS, set `ssl = on` in `postgresql.conf` and configure `ssl_cert_file` and `ssl_key_file`. Use a server certificate whose DNS subject alternative name matches the hostname in the client profiles. Keep the server private key under the database host's control with PostgreSQL's required permissions, such as `0600` owned by the database service user. Keep the CA signing key in your PKI. Send only the CA's public trust certificate to the NetBird host. Protect the `pg_hba.conf` rule order with per-role `hostssl` entries and reject unencrypted connections for those same database, user and client-address combinations before a broader rule can admit them. [PostgreSQL server TLS](https://www.postgresql.org/docs/17/ssl-tcp.html)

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

For a same-host installation, a Management DSN can contain the following settings.

```text
host=127.0.0.1 port=5432 dbname=netbird user=netbird_main passfile=/etc/netbird-ha/secrets/postgresql.pgpass sslmode=disable
```

## Configure a remote TLS connection

The installer profile is a root-only configuration for its `psql` prerequisite checks. The running Combined or standalone Management service reads the DSNs in its own protected configuration. Configure certificate verification for both paths. Use an absolute path outside the versioned release for the CA, such as `/etc/netbird-ha/postgresql-ca.pem`. Keep that file root-owned and protected from modification by the application user. Give that user read access and directory traversal. The same verified PEM CA can serve both clients.

Set the remote endpoint in `/etc/netbird-ha/postgresql.json` and use separate role-specific entries in the root-owned preflight passfile for that hostname. The example assumes the database server certificate covers `postgres.internal.example`.

```json
{
  "schema": 1,
  "host": "postgres.internal.example",
  "port": 5432,
  "sslmode": "verify-full",
  "sslrootcert": "/etc/netbird-ha/postgresql-ca.pem",
  "passfile": "/etc/netbird-ha/postgresql.pgpass",
  "databases": {
    "management": {"name": "netbird", "user": "netbird_main"},
    "identity": {"name": "netbird_auth", "user": "netbird_auth"},
    "events": {"name": "netbird_events", "user": "netbird_events"}
  }
}
```

In the protected Combined YAML, include the same endpoint and verification settings for the stores used by the service. After preparing the native service account, give it ownership of the application password file at `/etc/netbird-ha/secrets/postgresql.pgpass` with mode `0600`. The installer keeps its separate password file under root ownership. Embedded Dex uses the password in its protected DSN and honors `sslmode` and `sslrootcert` for both the normal store and the HA owner-registration connection. The example uses a placeholder for the identity password. Quote and escape the real value according to PostgreSQL's connection-string syntax. Keep runtime secrets out of shell history and shared logs. [PostgreSQL connection strings](https://www.postgresql.org/docs/17/libpq-connect.html#LIBPQ-CONNSTRING)

```yaml
server:
  store:
    engine: postgres
    dsn: >-
      host=postgres.internal.example port=5432 dbname=netbird user=netbird_main
      passfile=/etc/netbird-ha/secrets/postgresql.pgpass
      sslmode=verify-full sslrootcert=/etc/netbird-ha/postgresql-ca.pem
  authStore:
    engine: postgres
    dsn: >-
      host=postgres.internal.example port=5432 dbname=netbird_auth user=netbird_auth
      password='REPLACE_WITH_DEX_DATABASE_PASSWORD'
      sslmode=verify-full sslrootcert=/etc/netbird-ha/postgresql-ca.pem
  activityStore:
    engine: postgres
    dsn: >-
      host=postgres.internal.example port=5432 dbname=netbird_events user=netbird_events
      passfile=/etc/netbird-ha/secrets/postgresql.pgpass
      sslmode=verify-full sslrootcert=/etc/netbird-ha/postgresql-ca.pem
```

For Management HA, put the Management and event DSNs in the one-line files selected by `postgresDSNFile` and `eventPostgresDSNFile`. Apply the same TLS settings to optional PostgreSQL access-log and network-map connections when used. Keep the configured connection identity consistent across Management replicas. [Management HA configuration](stage05-management-ha.md)

Run installer preflight to check the server version, roles and database settings. After activation, exercise Management reads, embedded identity login and an audited application write. While those services are active, inspect the encrypted sessions at the database host.

```sql
SELECT a.datname, a.usename, a.client_addr, s.ssl, s.version
FROM pg_stat_activity AS a
JOIN pg_stat_ssl AS s ON s.pid = a.pid
WHERE a.datname IN ('netbird', 'netbird_auth', 'netbird_events')
ORDER BY a.datname, a.usename;
```

Check for the expected NetBird source address, database roles and `ssl = true` on each live application connection. The `psql` preflight establishes its own TLS session. A real application request and database-side connection evidence establish the runtime result separately. [PostgreSQL connection statistics](https://www.postgresql.org/docs/17/monitoring-stats.html#MONITORING-PG-STAT-SSL-VIEW)

## Maintain and restore

Keep security fixes current within the production PostgreSQL major version. Review database-driving application upgrades independently. Before a database migration, quiesce writers and retain verified PostgreSQL backups of every application store with the role and ownership mappings. Restore to clean validation databases and verify authenticated access, peer identity, policy, routes and audit history. The versioned release pointer and PostgreSQL schema are separate recovery boundaries. [Upgrade and restore](stage07-upgrade.md)
