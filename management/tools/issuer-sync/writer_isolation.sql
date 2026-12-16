-- writer_isolation.sql|management/tools/issuer-sync/writer_isolation.sql|rev 2.1.0
-- Apply once as the owner after access.sql. Enroll
-- dedicated service logins before starting any reader. NOLOGIN group roles
-- carry only table privileges, never an assignment to a stream.
BEGIN;
SET LOCAL search_path=pg_catalog,public;
SET LOCAL lock_timeout='2s';
CREATE TABLE public.issuer_principals(
 principal name PRIMARY KEY,principal_oid oid UNIQUE NOT NULL,
 duty text NOT NULL CHECK(duty IN ('init','reader')),stream_id uuid NOT NULL,
 activated_by name NOT NULL DEFAULT session_user,activated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(stream_id,duty)
);
CREATE TABLE public.issuer_transitions(
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,stream_id uuid NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),principal name NOT NULL DEFAULT session_user,
 prior bigint,applied bigint NOT NULL,acknowledged bigint NOT NULL,head bigint NOT NULL,
 digest text NOT NULL,blocked boolean NOT NULL,fault boolean NOT NULL,anchor_digest text NOT NULL
);
REVOKE ALL ON public.issuer_principals,public.issuer_transitions FROM PUBLIC;
CREATE FUNCTION public.issuer_assigned(scope_id uuid,required_duty text) RETURNS boolean
 LANGUAGE sql SECURITY DEFINER STABLE SET search_path=pg_catalog AS $fn$
 SELECT EXISTS (SELECT FROM public.issuer_principals a JOIN pg_roles r ON r.oid=a.principal_oid
  WHERE r.rolname=session_user AND r.rolname=a.principal AND a.stream_id=scope_id AND a.duty=required_duty
   AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolreplication AND NOT r.rolcreaterole
   AND pg_has_role(session_user,'netbranch_stream_'||a.duty,'MEMBER')
   AND NOT pg_has_role(session_user,'netbranch_stream_check','MEMBER')
   AND NOT pg_has_role(session_user,CASE a.duty WHEN 'reader' THEN 'netbranch_stream_init' ELSE 'netbranch_stream_reader' END,'MEMBER'))
$fn$;
REVOKE ALL ON FUNCTION public.issuer_assigned FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.issuer_assigned TO netbranch_stream_init,netbranch_stream_reader;
-- RLS is additive to the column privileges. Management read and row-lock
-- rights stay separate from the ability to import or acknowledge events.
DO $rls$
DECLARE rel text;
BEGIN
 FOREACH rel IN ARRAY ARRAY['issuer_scope','issuer_events','issuer_observed','issuer_generation','issuer_subject',
   'issuer_fence','issuer_members','issuer_outbox','issuer_snapshot','issuer_pages','issuer_evidence',
   'issuer_group_map','issuer_sponsors'] LOOP
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('CREATE POLICY stream_reader ON public.%I TO netbranch_stream_reader
    USING (public.issuer_assigned(stream_id,''reader''))',rel);
  EXECUTE format('CREATE POLICY stream_authorization ON public.%I FOR SELECT TO netbranch_stream_check USING(true)',rel);
  IF rel IN ('issuer_scope','issuer_group_map','issuer_sponsors') THEN
   EXECUTE format('CREATE POLICY stream_init ON public.%I TO netbranch_stream_init
     USING (public.issuer_assigned(stream_id,''init''))',rel);
  END IF;
 END LOOP;
END$rls$;
CREATE VIEW public.issuer_active_reader WITH (security_barrier=true) AS
 SELECT stream_id,deployment_id,org_id,issuer,audience,epoch,deadline,anchor_digest
 FROM public.issuer_live_scope WHERE public.issuer_assigned(stream_id,'reader');
GRANT SELECT ON public.issuer_active_reader TO netbranch_stream_reader;
CREATE POLICY stream_lock ON public.issuer_scope FOR UPDATE TO netbranch_stream_check USING(true) WITH CHECK(true);
ALTER TABLE public.issuer_disclosure ENABLE ROW LEVEL SECURITY;
CREATE POLICY stream_install ON public.issuer_disclosure TO netbranch_stream_reader
 USING(EXISTS(SELECT FROM public.issuer_sponsors x WHERE x.credential=issuer_disclosure.credential));
-- Monotonic stream history. No acknowledgment or activation without durable
-- supporting records. Hash chain and signatures are checked by the reader.
CREATE FUNCTION public.issuer_log_transition() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF NEW.cursor<OLD.cursor OR NEW.acknowledged<OLD.acknowledged OR NEW.head_cursor<OLD.head_cursor
   OR NEW.issued_ms<OLD.issued_ms OR (NEW.cursor=OLD.cursor AND NEW.digest<>OLD.digest)
   OR (NEW.head_cursor=OLD.head_cursor AND NEW.head_digest<>OLD.head_digest)
   OR (NEW.issued_ms=OLD.issued_ms AND NEW.expires_ms>OLD.expires_ms) THEN
   RAISE EXCEPTION 'stream regression' USING ERRCODE='23514';
  END IF;
  IF NEW.cursor>OLD.cursor AND NOT EXISTS(SELECT FROM public.issuer_events e
    WHERE e.stream_id=NEW.stream_id AND e.cursor=NEW.cursor AND e.digest=NEW.digest)
   OR NEW.acknowledged>OLD.acknowledged AND NOT EXISTS(SELECT FROM public.issuer_outbox o
    WHERE o.stream_id=NEW.stream_id AND o.cursor=NEW.acknowledged AND o.recorded_ms IS NOT NULL AND o.digest=NEW.digest)
   THEN RAISE EXCEPTION 'missing stream evidence' USING ERRCODE='23514'; END IF;
  IF OLD.blocked AND NOT NEW.blocked AND (NEW.cursor<>NEW.acknowledged OR NEW.cursor<>NEW.head_cursor OR NEW.fault
    OR NEW.digest<>NEW.head_digest OR EXISTS(SELECT FROM public.issuer_snapshot WHERE stream_id=NEW.stream_id))
    THEN RAISE EXCEPTION 'incomplete stream' USING ERRCODE='23514'; END IF;
  IF OLD.cursor=NEW.cursor AND OLD.head_cursor=NEW.head_cursor AND OLD.acknowledged=NEW.acknowledged
   AND OLD.blocked=NEW.blocked AND OLD.fault=NEW.fault AND OLD.anchor_digest=NEW.anchor_digest THEN RETURN NULL; END IF;
 END IF;
 INSERT INTO public.issuer_transitions(stream_id,prior,applied,acknowledged,head,digest,blocked,fault,anchor_digest)
 VALUES(NEW.stream_id,OLD.cursor,NEW.cursor,NEW.acknowledged,NEW.head_cursor,NEW.digest,NEW.blocked,NEW.fault,NEW.anchor_digest);
 RETURN NULL;
END$fn$;
REVOKE ALL ON FUNCTION public.issuer_log_transition FROM PUBLIC;
CREATE TRIGGER issuer_transition_audit AFTER INSERT OR UPDATE ON public.issuer_scope
 FOR EACH ROW EXECUTE FUNCTION public.issuer_log_transition();
-- The stream importer can only shorten existing authority, for an accepted
-- retirement or fence. It cannot create a lease or edit another stream's
-- receipt. Other roles keep their own grants and ownership checks.
CREATE FUNCTION public.issuer_restrict_withdrawal() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE sid uuid; is_cli boolean; subject_id uuid; peer_digest text;
BEGIN
 IF NOT pg_has_role(session_user,'netbranch_stream_reader','MEMBER')
    OR EXISTS(SELECT FROM pg_roles WHERE rolname=session_user AND rolsuper) THEN RETURN NEW; END IF;
 SELECT s.stream_id,s.audience='netbranch-cli' AND d.cli_stream=s.stream_id INTO sid,is_cli
 FROM public.issuer_scope s JOIN public.authority_deployment d
  ON d.id AND d.organization_id=s.org_id AND d.deployment_id=s.deployment_id
 WHERE public.issuer_assigned(s.stream_id,'reader');
 IF sid IS NULL THEN RAISE EXCEPTION 'stream custody unavailable' USING ERRCODE='42501'; END IF;
 IF TG_TABLE_NAME='authority_receipts' THEN
   IF OLD.outcome<>'pending' OR NEW.outcome<>'withdrawn' OR NEW.resolved_at IS NULL THEN
    RAISE EXCEPTION 'invalid receipt retirement' USING ERRCODE='42501'; END IF;
   IF EXISTS(SELECT FROM public.issuer_generation g WHERE g.stream_id=sid AND g.subject=OLD.subject
     AND g.correlation=OLD.token_sha256 AND g.retired) THEN RETURN NEW; END IF;
 END IF;
 IF NOT is_cli THEN RAISE EXCEPTION 'wrong stream' USING ERRCODE='42501'; END IF;
 IF TG_TABLE_NAME='accounts' THEN
  IF NEW.network_serial=OLD.network_serial+1 AND EXISTS(SELECT FROM public.authority_leases l
    WHERE l.account_id=OLD.id AND l.dirty AND l.deadline IS NULL AND l.withdrawn_at>0) THEN RETURN NEW; END IF;
 ELSIF TG_TABLE_NAME='authority_notifications' THEN
  IF EXISTS(SELECT FROM public.accounts a WHERE a.id=NEW.account_id AND a.network_serial=NEW.revision) THEN RETURN NEW; END IF;
 ELSE
  IF TG_TABLE_NAME='authority_leases' THEN
   IF (NEW.deadline IS NOT NULL OR NOT NEW.dirty OR NEW.revision<>OLD.revision+1
     OR NEW.withdrawn_at<OLD.withdrawn_at OR OLD.issuer_stream_id IS NOT NULL AND OLD.issuer_stream_id<>sid) THEN
   RAISE EXCEPTION 'invalid lease retirement' USING ERRCODE='42501';
  END IF;
  IF OLD.issuer_stream_id=sid AND (
    EXISTS (SELECT FROM public.issuer_generation g WHERE g.stream_id=sid
      AND g.subject=OLD.subject AND g.correlation=OLD.issuer_token AND g.retired)
    OR EXISTS (SELECT FROM public.issuer_fence f WHERE f.stream_id=sid
      AND f.scope IN ('application','signer') AND f.reason='signer_withdrawn' AND f.target=OLD.issuer_signer)
    ) THEN RETURN NEW; END IF;
  END IF;
  subject_id:=OLD.subject;
  peer_digest:=encode(sha256(convert_to('netbranch/resource-peer','UTF8')||decode('00','hex')||decode(OLD.peer_key,'base64')),'hex');
  IF EXISTS (SELECT FROM public.issuer_fence f WHERE f.stream_id=sid AND
   (f.scope='application' AND f.reason IN ('organization_disabled','scope_suspended') OR f.subject=subject_id AND
     (f.scope IN ('subject','entitlement') OR f.scope='peer' AND f.target=peer_digest))) THEN RETURN NEW; END IF;
 END IF;
 RAISE EXCEPTION 'no applicable withdrawal' USING ERRCODE='42501';
END$fn$;
REVOKE ALL ON FUNCTION public.issuer_restrict_withdrawal() FROM PUBLIC;
-- The service verifies the detached Ed25519 signature. The database also
-- requires the projection to reference those exact retained response bytes.
CREATE FUNCTION public.issuer_disclosure_guard() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE evidence jsonb;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF OLD.credential<>NEW.credential OR (OLD.terminal AND NOT NEW.terminal)
   OR NEW.head_cursor<OLD.head_cursor OR (NEW.head_cursor=OLD.head_cursor AND NEW.head_digest<>OLD.head_digest)
   OR NEW.subject_revision<OLD.subject_revision OR NEW.retirement_revision<OLD.retirement_revision
   OR NEW.entitlement_revision<OLD.entitlement_revision
   OR (NEW.entitlement_revision=OLD.entitlement_revision AND NEW.entitlement_digest<>OLD.entitlement_digest)
   OR NEW.issued_ms<OLD.issued_ms OR (NEW.issued_ms=OLD.issued_ms AND NEW.deadline>OLD.deadline)
  THEN RAISE EXCEPTION 'disclosure regression' USING ERRCODE='23514'; END IF;
  IF OLD.active AND NOT NEW.active AND (to_jsonb(OLD)-'active')=(to_jsonb(NEW)-'active') THEN RETURN NEW; END IF;
 END IF;
 SELECT convert_from(e.envelope,'UTF8')::jsonb INTO evidence
 FROM public.issuer_sponsors x JOIN public.issuer_evidence e USING(stream_id)
 JOIN public.issuer_scope s USING(stream_id)
 WHERE x.credential=NEW.credential AND e.request_sha256=NEW.request_sha256 AND e.response_sha256=NEW.response_sha256
 AND e.action='sponsor-v2' AND e.client_sha256=s.reader_leaf AND encode(sha256(e.envelope),'hex')=e.response_sha256
 AND s.cursor=NEW.head_cursor AND s.digest=NEW.head_digest AND s.acknowledged=s.cursor
 AND convert_from(e.envelope,'UTF8')::jsonb @> jsonb_build_object('protocol',2,'stream_id',s.stream_id,
  'deployment_id',s.deployment_id,'org_id',s.org_id,'epoch',s.epoch,'issuer',s.issuer,'audience',s.audience,
  'subject',x.subject,'credential_id',x.credential,'credential_revision',x.credential_revision,
  'peer_sha256',x.peer_sha256,'policy_sha256',x.policy_sha256,'active',NEW.active,'terminal',NEW.terminal,
  'cursor',NEW.head_cursor,'digest',NEW.head_digest,'issued_ms',NEW.issued_ms,
  'subject_revision',NEW.subject_revision,'retirement_revision',NEW.retirement_revision);
 IF NOT FOUND OR (evidence->>'expires_ms') IS NULL OR NEW.deadline>to_timestamp((evidence->>'expires_ms')::double precision/1000)
 OR (evidence->>'expires_ms')::bigint-NEW.issued_ms NOT BETWEEN 1 AND 15000
 OR (NEW.active AND (evidence->'entitlement' IS NULL OR
   (evidence->'entitlement'->'members') IS DISTINCT FROM NEW.members
   OR NOT (evidence->'entitlement' @> jsonb_build_object('complete',true,'mapping_version',NEW.mapped_version,
     'revision',NEW.entitlement_revision,'digest',NEW.entitlement_digest,'member_count',jsonb_array_length(NEW.members)))))
 THEN RAISE EXCEPTION 'disclosure evidence unavailable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END$fn$;
REVOKE ALL ON FUNCTION public.issuer_disclosure_guard FROM PUBLIC;
CREATE TRIGGER issuer_disclosure_evidence BEFORE INSERT OR UPDATE ON public.issuer_disclosure
 FOR EACH ROW EXECUTE FUNCTION public.issuer_disclosure_guard();
CREATE TRIGGER stream_withdraw_lease BEFORE UPDATE ON public.authority_leases
 FOR EACH ROW EXECUTE FUNCTION public.issuer_restrict_withdrawal();
CREATE TRIGGER stream_withdraw_receipt BEFORE UPDATE ON public.authority_receipts
 FOR EACH ROW EXECUTE FUNCTION public.issuer_restrict_withdrawal();
CREATE TRIGGER stream_withdraw_account BEFORE UPDATE OF network_serial ON public.accounts
 FOR EACH ROW EXECUTE FUNCTION public.issuer_restrict_withdrawal();
CREATE TRIGGER stream_withdraw_notify BEFORE INSERT OR UPDATE ON public.authority_notifications
 FOR EACH ROW EXECUTE FUNCTION public.issuer_restrict_withdrawal();
COMMIT;
