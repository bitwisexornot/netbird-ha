<!-- stage03-postgresql.md|docs/ha-parity/stage03-postgresql.md|rev 4.0.0 -->

# PostgreSQL prerequisites for NetBranch

Install and start PostgreSQL 17.11 or later before running the native NetBranch installer. Use the database host's supported package source or an existing managed service. On Debian or Ubuntu, verify the actual server version after package installation. The distribution's default PostgreSQL package can select a different major version. [PostgreSQL on Debian](https://www.postgresql.org/download/linux/debian/) · [PostgreSQL on Ubuntu](https://www.postgresql.org/download/linux/ubuntu/)

Use the writable primary, UTF-8 and the default `READ COMMITTED` isolation level. Preserve the database service and its storage independently of NetBranch releases. The database administrator owns PostgreSQL installation, upgrades, role provisioning, TLS, backups and recovery. NetBranch's installer requires the distribution's `psql` client on its own host.

## Listen and authenticate

Find the actual server files from the PostgreSQL administrator's `psql` session. A Debian or Ubuntu packaged cluster typically keeps its settings under `/etc/postgresql/<major>/<cluster>/`. The query also works for a custom cluster, where those paths may differ.

```sql
SHOW config_file;
SHOW hba_file;
SHOW data_directory;
```

Manage `postgresql.conf`, `pg_hba.conf`, the server's private TLS key and the database storage on the database host under its own PostgreSQL service account and packaging rules. The NetBranch host holds the client trust certificate and protected connection profiles described below.

Set `password_encryption = 'scram-sha-256'` before assigning application passwords. Configure PostgreSQL to listen only on the private addresses needed by the application. For a remote server, enable TLS, supply a certificate matching the database hostname, and place per-database `hostssl` records for each allowed user and Management host before broader rules. Allow access through the private network and firewall only from the relevant hosts. Use numeric loopback addresses for an unencrypted same-host connection. [PostgreSQL authentication rules](https://www.postgresql.org/docs/17/auth-pg-hba-conf.html) · [Connection verification](https://www.postgresql.org/docs/17/libpq-ssl.html)

The following records admit an encrypted connection from a single application host at a documentation-only address and explicitly reject its plaintext connections. Substitute the real Management host address and repeat for any additional replicas.

```text
hostssl   netbranch        netbranch_main    192.0.2.20/32 scram-sha-256
hostssl   netbranch_events netbranch_events  192.0.2.20/32 scram-sha-256
hostnossl netbranch        netbranch_main    192.0.2.20/32 reject
hostnossl netbranch_events netbranch_events  192.0.2.20/32 reject
```

Keep example records bounded to your actual deployment. For loopback-only connections at `127.0.0.1`, use `host` with the `127.0.0.1/32` source restriction and SCRAM. Apply configuration with the database host's standard service management. Verify the loaded authentication rules and check connections through the network path used by NetBranch.

For remote TLS, set `ssl = on` in `postgresql.conf` and configure `ssl_cert_file` and `ssl_key_file`. Use a server certificate whose DNS subject alternative name matches the hostname in the client profiles. Keep the server private key under the database host's control with PostgreSQL's required permissions, such as `0600` owned by the database service user. Keep the CA signing key in your PKI. Send only the CA's public trust certificate to the NetBranch host. Protect the `pg_hba.conf` rule order with per-role `hostssl` entries and reject unencrypted connections for those same database, user and client-address combinations before a broader rule can admit them. [PostgreSQL server TLS](https://www.postgresql.org/docs/17/ssl-tcp.html)

## Create databases and logins

The following example is for empty databases. Reuse and verify the existing roles and ownership when migrating a deployment. Run these commands through your PostgreSQL administrator's `psql` session. The `\password` commands prompt for distinct new passwords without placing plaintext in the SQL example.

```sql
SET password_encryption = 'scram-sha-256';

CREATE ROLE netbranch_main LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE netbranch_events LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
\password netbranch_main
\password netbranch_events

CREATE DATABASE netbranch OWNER netbranch_main TEMPLATE template0 ENCODING 'UTF8';
CREATE DATABASE netbranch_events OWNER netbranch_events TEMPLATE template0 ENCODING 'UTF8';

REVOKE ALL ON DATABASE netbranch FROM PUBLIC;
REVOKE ALL ON DATABASE netbranch_events FROM PUBLIC;
```

Each role owns its database in this example. An existing role may instead have the necessary migration grants and ownership on existing objects. Every login needs `USAGE` and `CREATE` in its active schema and the appropriate privileges on tables and other objects it manages. For a dedicated access-log store, create a third database and role on the same principle. [PostgreSQL role controls](https://www.postgresql.org/docs/17/sql-createrole.html)

| Application store | Database and role in the example | Combined settings |
| --- | --- | --- |
| Management and primary network-map data | `netbranch` and `netbranch_main` | the protected HA `postgresDSNFile` |
| Activity and audit events | `netbranch_events` and `netbranch_events` | the protected HA `eventPostgresDSNFile` |
| Optional dedicated access logs | A separate database and role | the protected HA `accessLogPostgresDSNFile` |

Enroll the external issuer through [identity trust](../IDENTITY_TRUST.md). Keep the issuer, datastore encryption key and identity settings stable on each replica. The optional network-map read replica has its own role and topology. The installer requires the writable authority for its primary checks. [Management HA configuration](stage05-management-ha.md)

## Verify the prerequisite

Create a private copy of [postgresql.example.json](../../infrastructure_files/native/postgresql.example.json). Set each declared database and user to the real service values. Select `sslmode: "verify-full"` and `sslrootcert` for a remote connection. A numeric loopback address can use `sslmode: "disable"` if both services share the host. Use the root-owned preflight password file `/etc/netbranch/postgresql.pgpass` in PostgreSQL's `hostname:port:database:username:password` format with mode `0600`. Use one exact record per store and escape colons or backslashes according to libpq. The private installer and service profiles refer to this PostgreSQL profile by absolute path. [PostgreSQL password file](https://www.postgresql.org/docs/17/libpq-pgpass.html) · [NetBranch installer](../../infrastructure_files/native/INSTALLER.md)

For a same-host installation, a Management DSN can contain the following settings.

```text
host=127.0.0.1 port=5432 dbname=netbranch user=netbranch_main passfile=/etc/netbranch/secrets/postgresql.pgpass sslmode=disable
```

## Configure a remote TLS connection

The installer profile is a root-only configuration for its `psql` prerequisite checks. The running Combined or standalone Management service reads the DSNs in its own protected configuration. Configure certificate verification for both paths. Use an absolute path outside the versioned release for the CA, such as `/etc/netbranch/postgresql-ca.pem`. Keep that file root-owned and protected from modification by the application user. Give that user read access and directory traversal. The same verified PEM CA can serve both clients.

Set the remote endpoint in `/etc/netbranch/postgresql.json` and use separate role-specific entries in the root-owned preflight passfile for that hostname. The example assumes the database server certificate covers `postgres.internal.example`.

```json
{
  "schema": 1,
  "host": "postgres.internal.example",
  "port": 5432,
  "sslmode": "verify-full",
  "sslrootcert": "/etc/netbranch/postgresql-ca.pem",
  "passfile": "/etc/netbranch/postgresql.pgpass",
  "databases": {
    "management": {"name": "netbranch", "user": "netbranch_main"},
    "events": {"name": "netbranch_events", "user": "netbranch_events"}
  }
}
```

The runtime service has its own application password file at `/etc/netbranch/secrets/postgresql.pgpass`, mode `0600`, owned by the service account. Keep the preflight password file root-owned. Specify the DSN paths in the [Management HA file](stage05-management-ha.md), selected through `server.managementHAConfigFile` in Combined or `ManagementHAConfigFile` in standalone Management. Each DSN file contains exactly one line. These two examples correspond to the primary and event stores respectively.

```text
host=postgres.internal.example port=5432 dbname=netbranch user=netbranch_main passfile=/etc/netbranch/secrets/postgresql.pgpass sslmode=verify-full sslrootcert=/etc/netbranch/postgresql-ca.pem
host=postgres.internal.example port=5432 dbname=netbranch_events user=netbranch_events passfile=/etc/netbranch/secrets/postgresql.pgpass sslmode=verify-full sslrootcert=/etc/netbranch/postgresql-ca.pem
```

Set `server.store.engine` to `postgres` in Combined and provision a shared `server.store.encryptionKey`. Inline DSNs, SQLite paths, secondary store overrides and a separate cache selector are refused. Keep the PostgreSQL endpoint identity consistent across replicas. Use TLS for remote access-log and network-map databases too. Issue separate stream-scoped logins for the external issuer readers under the approved commissioning procedure. Those readers do not own the databases.

Run installer preflight to check the server version, roles and database settings. After activation, exercise Management reads, external sign-in and an audited application write. While those services are active, inspect the encrypted sessions at the database host.

```sql
SELECT a.datname, a.usename, a.client_addr, s.ssl, s.version
FROM pg_stat_activity AS a
JOIN pg_stat_ssl AS s ON s.pid = a.pid
WHERE a.datname IN ('netbranch', 'netbranch_events')
ORDER BY a.datname, a.usename;
```

Check for the expected NetBranch source address, database roles and `ssl = true` on each live application connection. The `psql` preflight establishes its own TLS session. A real application request and database-side connection evidence establish the runtime result separately. [PostgreSQL connection statistics](https://www.postgresql.org/docs/17/monitoring-stats.html#MONITORING-PG-STAT-SSL-VIEW)

## Maintain and restore

Keep security fixes current within the production PostgreSQL major version. Review database-driving application upgrades independently. Before a database migration, quiesce writers and retain verified PostgreSQL backups of every application store with the role and ownership mappings. Restore to clean validation databases and verify authenticated access, peer identity, policy, routes and audit history. The versioned release pointer and PostgreSQL schema are separate recovery boundaries. [Upgrade and restore](stage07-upgrade.md)
