-- upgrade.sql|management/server/authority/upgrade.sql|rev 2.0.0
-- Executes inside the offline serializable upgrade after checking version one.
CREATE TABLE authority_deployment(
 id boolean PRIMARY KEY DEFAULT true CHECK(id),
 deployment_id uuid UNIQUE NOT NULL,
 organization_id uuid NOT NULL,
 config_digest text NOT NULL CHECK(config_digest ~ '^[a-f0-9]{64}$'),
 dashboard_stream uuid NOT NULL,
 cli_stream uuid NOT NULL CHECK(cli_stream<>dashboard_stream),
 active boolean NOT NULL DEFAULT true,
 operation_id uuid UNIQUE NOT NULL,
 predecessor_sha256 text NOT NULL,
 review_sha256 text NOT NULL,
 readback_sha256 text NOT NULL,
 trust_sha256 text NOT NULL,
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE authority_maintenance (
 operation_id uuid PRIMARY KEY, ordinal bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
 predecessor text NOT NULL UNIQUE, change_digest text NOT NULL UNIQUE, request_digest text NOT NULL, approval_digest text NOT NULL,
 purpose text NOT NULL, recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE authority_tombstones(subject uuid PRIMARY KEY, operation_id uuid NOT NULL UNIQUE, retired_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE authority_audit_cursor(id boolean PRIMARY KEY CHECK(id),last_sequence bigint NOT NULL);
INSERT INTO authority_audit_cursor VALUES(true,0);
CREATE FUNCTION authority_audit_number() RETURNS bigint LANGUAGE plpgsql SET search_path FROM CURRENT AS $fn$
DECLARE n bigint;
BEGIN
 UPDATE authority_audit_cursor SET last_sequence=last_sequence+1 WHERE id RETURNING last_sequence INTO STRICT n;
 RETURN n;
END $fn$;
CREATE TABLE authority_audit (
 sequence bigint PRIMARY KEY DEFAULT authority_audit_number(),
 event_id uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(),
 action text NOT NULL, principal_digest text NOT NULL, operation_digest text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE authority_audit_receipt (
 sequence bigint PRIMARY KEY REFERENCES authority_audit,
 event_digest text NOT NULL, remote_receipt_sha256 text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION authority_log_receipt() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $fn$
BEGIN
 IF TG_OP='UPDATE' AND OLD.outcome=NEW.outcome THEN RETURN NEW; END IF;
 INSERT INTO authority_audit(action,principal_digest,operation_digest)
 VALUES(NEW.kind||'.'||NEW.outcome,
 encode(sha256(convert_to('principal/'||NEW.subject::text,'UTF8')),'hex'),
 encode(sha256(convert_to('operation/'||NEW.operation_id::text,'UTF8')),'hex'));
 RETURN NEW;
END $fn$;
-- A reader may retire a pending admission but never receive generic audit
-- writer access. Freeze object lookup to the database owner's trusted schema.
DO $seal$
BEGIN
 IF EXISTS(SELECT FROM pg_namespace n, LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a
 WHERE n.nspname=current_schema() AND a.grantee=0 AND a.privilege_type='CREATE') THEN
  RAISE EXCEPTION 'application schema must not be publicly writable';
 END IF;
 EXECUTE format('ALTER FUNCTION %I.authority_log_receipt() SECURITY DEFINER SET search_path TO pg_catalog,%I,pg_temp',current_schema(),current_schema());
 EXECUTE format('ALTER FUNCTION %I.authority_audit_number() SET search_path TO pg_catalog,%I,pg_temp',current_schema(),current_schema());
END $seal$;
REVOKE EXECUTE ON FUNCTION authority_log_receipt(),authority_audit_number() FROM PUBLIC;
CREATE TRIGGER authority_receipt_audit AFTER INSERT OR UPDATE OF outcome ON authority_receipts
 FOR EACH ROW EXECUTE FUNCTION authority_log_receipt();
CREATE FUNCTION authority_immutable_row() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
 RAISE EXCEPTION 'immutable authority record';
END $fn$;
CREATE TRIGGER authority_audit_immutable BEFORE UPDATE OR DELETE ON authority_audit
 FOR EACH ROW EXECUTE FUNCTION authority_immutable_row();
CREATE TRIGGER authority_maintenance_immutable BEFORE UPDATE OR DELETE ON authority_maintenance
 FOR EACH ROW EXECUTE FUNCTION authority_immutable_row();
CREATE TRIGGER authority_tombstone_immutable BEFORE UPDATE OR DELETE ON authority_tombstones
 FOR EACH ROW EXECUTE FUNCTION authority_immutable_row();
CREATE FUNCTION authority_prevent_reuse() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $fn$
BEGIN
 IF NOT NEW.disabled AND EXISTS(SELECT FROM authority_tombstones WHERE subject=NEW.subject) THEN
  RAISE EXCEPTION 'retired subject';
 END IF;
 RETURN NEW;
END $fn$;
CREATE TRIGGER authority_prevent_reuse BEFORE INSERT OR UPDATE ON authority_bindings
 FOR EACH ROW EXECUTE FUNCTION authority_prevent_reuse();
ALTER TABLE authority_site DROP CONSTRAINT authority_site_version_check;
UPDATE authority_site SET version=2 WHERE singleton AND version=1;
ALTER TABLE authority_site ADD CONSTRAINT authority_site_version_check CHECK(version=2);
-- Monotonic directory revisions replace the old wall-clock ordering. A new
-- human assertion and a new peer proof are required after this boundary.
UPDATE authority_bindings SET asserted_at=0,snapshot_sha256='',mapped_sha256='',conflicted=false,reconciled=false,reviewed_allow_groups=NULL;
UPDATE authority_leases SET revision=revision+1,deadline=NULL,dirty=true,withdrawn_at=greatest(withdrawn_at,floor(extract(epoch FROM clock_timestamp()))::bigint);
REVOKE ALL ON authority_audit_cursor,authority_audit,authority_audit_receipt,authority_deployment,authority_maintenance,authority_tombstones FROM PUBLIC;
