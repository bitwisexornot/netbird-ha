-- scope_isolation.sql|management/tools/issuer-sync/scope_isolation.sql|rev 4.0.0
-- Replace only the retirement trigger, preserving the existing role grants.
SELECT 'public.issuer_restrict_withdrawal()'::regprocedure;
CREATE OR REPLACE FUNCTION public.issuer_restrict_withdrawal() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE sid uuid; is_cli boolean; subject_id uuid; peer_digest text;
BEGIN
 IF NOT pg_has_role(session_user,'nbha_stream_reader','MEMBER')
    OR EXISTS(SELECT FROM pg_roles WHERE rolname=session_user AND rolsuper) THEN RETURN NEW; END IF;
 SELECT s.stream_id,s.audience='netbird-cli' AND d.cli_stream=s.stream_id INTO sid,is_cli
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
  peer_digest:=encode(sha256(convert_to('netbird-ha/v1/resource-peer','UTF8')||decode('00','hex')||decode(OLD.peer_key,'base64')),'hex');
  IF EXISTS (SELECT FROM public.issuer_fence f WHERE f.stream_id=sid AND
   (f.scope='application' AND f.reason IN ('organization_disabled','scope_suspended') OR f.subject=subject_id AND
     (f.scope IN ('subject','entitlement') OR f.scope='peer' AND f.target=peer_digest))) THEN RETURN NEW; END IF;
 END IF;
 RAISE EXCEPTION 'no applicable withdrawal' USING ERRCODE='42501';
END$fn$;
REVOKE ALL ON FUNCTION public.issuer_restrict_withdrawal() FROM PUBLIC;
