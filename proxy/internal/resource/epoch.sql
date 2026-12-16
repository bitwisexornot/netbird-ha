-- epoch.sql|proxy/internal/resource/epoch.sql|rev 4.0.0
-- Apply once as a dedicated migration owner on the Management primary.
-- Install sslinfo in nb_epoch_tls under a trusted administrator first.
-- Runtime privileges are limited to USAGE and EXECUTE on this exact function.
BEGIN;
CREATE SCHEMA nb_resource_epoch;
REVOKE ALL ON SCHEMA nb_resource_epoch FROM PUBLIC;
CREATE TABLE nb_resource_epoch.readers (
  login_oid oid PRIMARY KEY,
  login_name name NOT NULL UNIQUE,
  client_serial numeric NOT NULL UNIQUE CHECK (client_serial>0),
  deployment_id uuid NOT NULL,
  organization_id uuid NOT NULL,
  resource_id uuid NOT NULL,
  proxy text NOT NULL CHECK (length(proxy) BETWEEN 1 AND 256),
  valid_until timestamptz NOT NULL,
  enabled boolean NOT NULL DEFAULT false,
  UNIQUE (deployment_id,resource_id,proxy)
);
REVOKE ALL ON nb_resource_epoch.readers FROM PUBLIC;

CREATE FUNCTION nb_resource_epoch.matches(uuid,uuid,uuid,text,text,text,bigint,text)
RETURNS boolean LANGUAGE sql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog
AS $body$
  SELECT NOT pg_is_in_recovery() AND current_setting('fsync')='on'
     AND current_setting('synchronous_commit') IN ('on','remote_apply')
     AND EXISTS(
       SELECT FROM nb_resource_epoch.readers r
       JOIN pg_catalog.pg_roles u ON u.oid=r.login_oid AND u.rolname=r.login_name
       JOIN public.authority_deployment d ON d.id AND d.active
          AND d.deployment_id=r.deployment_id AND d.organization_id=r.organization_id
       JOIN public.authority_site s ON s.singleton AND s.version=2
       WHERE r.login_name=session_user AND u.rolcanlogin AND NOT u.rolsuper
         AND nb_epoch_tls.ssl_is_used() AND nb_epoch_tls.ssl_client_cert_present()
         AND nb_epoch_tls.ssl_version()='TLSv1.3' AND nb_epoch_tls.ssl_client_serial()=r.client_serial
         AND NOT u.rolcreatedb AND NOT u.rolcreaterole AND NOT u.rolreplication
         AND NOT u.rolbypassrls AND NOT u.rolinherit
         AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.member=u.oid)
         AND NOT has_any_column_privilege(u.oid,'public.authority_site','SELECT,INSERT,UPDATE,REFERENCES')
         AND NOT has_table_privilege(u.oid,'public.authority_site','DELETE,TRUNCATE,TRIGGER')
         AND r.enabled AND r.valid_until>clock_timestamp() AND isfinite(r.valid_until)
         AND r.deployment_id=$1 AND r.organization_id=$2 AND r.resource_id=$3 AND r.proxy=$4
         AND s.tenant=$5 AND s.issuer=$6 AND s.jwks_epoch=$7 AND s.jwks_sha256=$8
         AND $7>0 AND $8 ~ '^[0-9a-f]{64}$');
$body$;
REVOKE ALL ON FUNCTION nb_resource_epoch.matches(uuid,uuid,uuid,text,text,text,bigint,text) FROM PUBLIC;
COMMIT;
