<!-- EPOCH.md|proxy/internal/resource/EPOCH.md|rev 4.0.0 -->
# Private resource verifier enrollment

The `resource` listener uses the same PostgreSQL primary and JWKS commitment as Management. Management alone advances `public.authority_site` after verification. Each proxy can only ask whether the exact publication it is using still matches. This includes cached JWKS within the identity policy's freshness window. A higher, older or different publication, expired cache, unreachable writer or stale replica closes this path before backend contact. There is no local proxy epoch file.

Use the [version 3 example](../../examples/proxy-resource.example.json) and the [resource journal migrations](../../README.md#enrolling-and-upgrading-protected-services). Management enrollment stays at version 2. Fencing writers, draining old proxies and disabling old credentials are part of the deployment. Leave public access and direct access to applications closed.

## Database and identity

1. Verify the intended primary, site identity, authority schema version 2 in `public`, active deployment, tenant, organization, issuer, durability and most recent signed publication. Restore or promotion requires a comparison with the external custody record of accepted publications. A single restored database cannot detect rollback of itself and all clients. Never lower the bootstrap minimum to make a restored site start.
2. Use one non-login migration owner and one dedicated LOGIN per proxy and resource. Give no application or Management role to a LOGIN. Remove public rights to create objects or read protected tables. Review effective role grants, defaults and inherited privileges before installing. The function is security-definer code with a fixed catalog search path. Keep schema changes under trusted custody.
3. As the administrator in the intended database, adapt and apply the following from the repository root with `psql -X -v ON_ERROR_STOP=1`. The schema script has its own transaction. Record the file digest, owner and resulting ACLs. Have a trusted database administrator install the bundled PostgreSQL 17 sslinfo extension in the locked nb_epoch_tls schema. A preexisting installation in another schema requires review before commissioning. Never move or replace an extension used by other applications without reviewing those dependencies. The owner receives four current-session TLS accessors, the indicated authority reads and temporary database creation rights to create the reader schema. No statistics or monitoring role is required.

```sql
CREATE ROLE nb_epoch_owner NOLOGIN NOINHERIT;
CREATE SCHEMA nb_epoch_tls;
REVOKE ALL ON SCHEMA nb_epoch_tls FROM PUBLIC;
CREATE EXTENSION sslinfo WITH SCHEMA nb_epoch_tls;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA nb_epoch_tls FROM PUBLIC;
GRANT USAGE ON SCHEMA nb_epoch_tls TO nb_epoch_owner;
GRANT EXECUTE ON FUNCTION nb_epoch_tls.ssl_is_used(), nb_epoch_tls.ssl_version(),
  nb_epoch_tls.ssl_client_cert_present(), nb_epoch_tls.ssl_client_serial() TO nb_epoch_owner;
GRANT CREATE ON DATABASE netbranch TO nb_epoch_owner;
GRANT USAGE ON SCHEMA public TO nb_epoch_owner;
GRANT SELECT ON public.authority_site, public.authority_deployment TO nb_epoch_owner;
SET ROLE nb_epoch_owner;
\i proxy/internal/resource/epoch.sql
RESET ROLE;
REVOKE CREATE ON DATABASE netbranch FROM nb_epoch_owner;

CREATE ROLE nb_epoch_sales_a LOGIN NOINHERIT NOSUPERUSER NOCREATEDB
  NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL;
GRANT CONNECT ON DATABASE netbranch TO nb_epoch_sales_a;
GRANT USAGE ON SCHEMA nb_resource_epoch TO nb_epoch_sales_a;
GRANT EXECUTE ON FUNCTION nb_resource_epoch.matches(uuid,uuid,uuid,text,text,text,bigint,text)
  TO nb_epoch_sales_a;
```

4. Configure PostgreSQL TLS 1.3, a dedicated trusted client CA and a current revocation list on every approved primary. The client certificate CN must equal the LOGIN. The server certificate SAN must include the exact DNS name. Use direct client-certificate authentication and a host firewall. Put the following entries **before** any permissive records in `pg_hba.conf`. Reload and verify the effective rules. Deny the role access to other databases, local sockets and unapproved addresses.

```text
hostssl netbranch nb_epoch_sales_a 10.26.20.21/32 cert
host    all     nb_epoch_sales_a all             reject
local   all     nb_epoch_sales_a                 reject
```

5. Register the reader under the migration owner. Supply the certificate serial as a positive decimal integer. Use the exact IDs in both enrollment files, the registered proxy ID and a finite UTC expiry no later than certificate expiry. The following requires reviewed `psql` variables and creates a disabled reader. Review the resulting row and certificate hashes independently before enabling it. The proxy must have no direct table privileges.

```sql
SET ROLE nb_epoch_owner;
INSERT INTO nb_resource_epoch.readers
  (login_oid,login_name,client_serial,deployment_id,organization_id,resource_id,proxy,valid_until)
VALUES
  ('nb_epoch_sales_a'::regrole,'nb_epoch_sales_a',:'client_serial'::numeric,
   :'deployment_id'::uuid,:'organization_id'::uuid,:'resource_id'::uuid,
   :'proxy_id',:'expires_utc'::timestamptz);
RESET ROLE;
```

## Proxy configuration and operation

Set `vendor.epochDatabase.database` to `netbranch` and `user` to `nb_epoch_sales_a` for the example. Use distinct IPv4 private addresses for the pinned destination `10.26.20.11:5432` and source `10.26.20.21`. Use `host` of `primary.private.example:5432` for identity checks. The socket connects only to the literal address. Use a dedicated private CA, numbered PEM CRL, client certificate, service-owned `0600` key and lowercase DER SHA-256 pins for both leaves. Use the independently reviewed minimum acceptable CRL number. Protect all parent directories against writes by other users. Never reuse a decision or application client key. The database profile takes no password, DSN, signing key or signing digest.

Set `minimumEpoch` and `minimumKeyset` to the current approved JWKS revision and snapshot SHA-256. Check Management has accepted the publication on the primary before admitting traffic. Enable the reviewed row using the owner while the listener is drained.

```sql
SET ROLE nb_epoch_owner;
UPDATE nb_resource_epoch.readers SET enabled=true
WHERE login_oid='nb_epoch_sales_a'::regrole
  AND client_serial=:'client_serial'::numeric
  AND deployment_id=:'deployment_id'::uuid AND organization_id=:'organization_id'::uuid
  AND resource_id=:'resource_id'::uuid AND proxy=:'proxy_id'
  AND valid_until>clock_timestamp() AND isfinite(valid_until) AND NOT enabled
RETURNING login_name, resource_id, proxy, valid_until;
RESET ROLE;
```

Require exactly one row. Validate a real resource request and deliberate withdrawal in a disposable site first. For revocation, disable the row, fence the login, revoke its certificate and drain outstanding requests. For a new client serial, role OID, destination leaf, CA, CRL or issuer, repeat custody review, update the protected records and restart the drained replica. Never fail over to a read replica, an unauthenticated proxy or a previously accepted local file. The comparison uses a fresh certificate-bound connection and a two-second upper bound inside the request deadline. Size PostgreSQL connection and TLS capacity for peak concurrent verification.

## Repeat the isolated qualification

Use the [workspace toolchain](../../../docs/BUILD_DEPLOY.md) to compile the executables outside the guest. These commands compile without running tests.

```sh
install -d -m 0700 /srv/qualification
for entry in resourcegate:management/server/resourcegate backend:proxy/backend \
             resource:proxy/internal/resource transport:management/server/issuerstate/transport
do
    go test -c -mod=readonly -trimpath -p 8 \
      -o "/srv/qualification/${entry%%:*}.test" "./${entry#*:}"
done
install -m 0700 proxy/tests/qualify-resource-guest.sh /srv/qualification/
(cd /srv/qualification && sha256sum *.test qualify-resource-guest.sh > SHA256SUMS)
```

Copy the directory through a protected channel to a disposable Debian Trixie QEMU guest. Compare the manifest through a separate trusted channel. Install `iproute2`, `util-linux`, `systemd` and the stock Debian server `postgresql-17` version `17.12-0+deb13u1` with matching client utilities. Use root in the guest with private network and mount namespace support. Do not run on a live application database.

```sh
cd /srv/qualification
sha256sum -c SHA256SUMS
bash ./qualify-resource-guest.sh /srv/qualification
```

The harness isolates the socket directory, uses temporary loopback addresses and starts a fresh database cluster. It runs protected rotation and transport checks as root, then uses the disposable database owner for five isolated databases. It checks authorization replay and refusal, application delivery and status, response framing, the backend TLS boundary and the certificate-only shared epoch reader. The process stops PostgreSQL and removes the temporary data on normal exit. Separate site qualification still needs real independently enrolled peers, keys, withdrawal feeds, application handlers, writer failover and restore procedures.
