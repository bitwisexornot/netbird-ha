-- sponsor_upgrade.sql|management/server/workload/sponsor_upgrade.sql|rev 2.1.0
-- Install exactly once, after the 2.0 credential schema, while fenced.
BEGIN;
SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog,public;
SELECT pg_advisory_xact_lock(hashtextextended('netbird-ha/credential/v1',0));
-- Explicit enrollment changes the entire stream. There is no per-credential
-- fallback to a human session if an approval is missing or disabled.
CREATE VIEW credential_v2.eligible AS
 SELECT g.credential,q.user_id,q.deadline
 FROM credential_v2.grants g JOIN public.issuer_live_sponsor q
   ON q.stream_id=g.stream AND q.subject=g.sponsor AND q.subject_revision=g.subject_revision
    AND q.account_id=g.local_account AND q.credential=g.credential AND q.policy_sha256=g.issuer_policy
    AND q.credential_revision=g.revision AND q.peer_sha256 IS NOT DISTINCT FROM g.peer_hash
 UNION ALL
 SELECT g.credential,q.user_id,s.deadline
 FROM credential_v2.grants g JOIN public.issuer_live_subject q
   ON q.stream_id=g.stream AND q.subject=g.sponsor AND q.revision=g.subject_revision AND q.account_id=g.local_account
 JOIN public.issuer_live_scope s ON s.stream_id=g.stream
 WHERE NOT EXISTS (SELECT FROM public.issuer_sponsors x WHERE x.stream_id=g.stream);
CREATE FUNCTION credential_v2.check_sponsor() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM 1 FROM public.issuer_scope WHERE stream_id=NEW.stream FOR SHARE;
 IF NOT FOUND OR EXISTS(SELECT FROM public.issuer_fence f WHERE f.stream_id=NEW.stream
      AND ((f.scope='peer' AND f.target=NEW.peer_hash) OR (f.scope='subject' AND f.subject=NEW.sponsor)))
    OR NOT EXISTS (SELECT FROM credential_v2.eligible e WHERE e.credential=NEW.credential) THEN
   RAISE EXCEPTION 'credential sponsor unavailable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END$$;
REVOKE ALL ON FUNCTION credential_v2.check_sponsor() FROM PUBLIC;
CREATE TRIGGER credential_sponsor AFTER INSERT ON credential_v2.grants
 FOR EACH ROW EXECUTE FUNCTION credential_v2.check_sponsor();
-- This is only a necessary lease predicate. An endpoint must also bind the
-- current device and peer proof and apply the exact reviewed destination ACL.
CREATE OR REPLACE VIEW credential_v2.machine_epochs AS
 SELECT g.credential,g.target,g.peer_hash,g.local_rights,g.local_account,m.latest,least(m.deadline,g.valid_until,s.deadline,subj.deadline) AS deadline
 FROM credential_v2.machines m JOIN credential_v2.grants g USING(credential)
 JOIN credential_v2.operations op ON op.operation=m.latest AND op.credential=m.credential
  AND op.action='machine_connect' AND op.outcome='committed' AND op.until_utc=m.deadline
 JOIN credential_v2.receipts rec ON rec.operation=op.operation AND rec.decision=op.decision AND rec.credential=op.credential
 JOIN credential_v2.eligible subj ON subj.credential=g.credential
 JOIN public.authority_deployment active ON active.id AND active.active AND active.config_digest=g.profile_sha256
 JOIN public.issuer_live_scope s ON s.stream_id=g.stream AND s.deployment_id=g.deployment
 JOIN public.authority_bindings b ON b.subject=g.sponsor AND b.account_id=g.local_account
 JOIN public.users u ON u.id=b.user_id AND u.account_id=b.account_id
 WHERE s.audience='netbird-cli' AND g.family='machine' AND NOT b.disabled AND NOT b.conflicted
 AND NOT u.blocked AND NOT u.pending_approval AND NOT u.is_service_user
 AND u.role=b.approved_role AND NOT EXISTS (SELECT FROM public.issuer_fence f WHERE f.stream_id=g.stream AND f.scope='peer' AND f.target=g.peer_hash)
 AND m.deadline>clock_timestamp() AND g.valid_until>clock_timestamp()
 AND NOT EXISTS (SELECT FROM credential_v2.retired x WHERE x.credential=g.credential);
-- The gateway receives no UPDATE privilege on issuer_scope, public accounts,
-- grants or reviewer evidence. This function takes shared authority locks in
-- the same order as Management. Retirement must wait for the grant row.
CREATE OR REPLACE FUNCTION credential_v2.guard(
 cid uuid, rev bigint, packet text, profile_hash text, deployment_uuid uuid, org uuid, issuer_id text,
 stream_uuid uuid, expected_epoch bigint, purpose text, pat_peer text)
 RETURNS TABLE(head bigint,head_digest text,cutoff timestamptz,is_up boolean)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE bound timestamptz; partner_bound timestamptz; g credential_v2.grants; partner credential_v2.grants; uid text;
BEGIN
 PERFORM 1 FROM public.issuer_scope WHERE stream_id=stream_uuid FOR SHARE;
 IF NOT FOUND OR NOT EXISTS (SELECT FROM public.authority_deployment WHERE id AND active AND config_digest=profile_hash
  AND deployment_id=deployment_uuid AND organization_id=org FOR SHARE) THEN RETURN; END IF;
 SELECT * INTO g FROM credential_v2.grants WHERE credential=cid AND executor=session_user AND profile_sha256=profile_hash AND revision=rev AND envelope=packet
  AND deployment=deployment_uuid AND stream=stream_uuid AND valid_until>clock_timestamp();
 IF NOT FOUND OR NOT ((g.family='machine' AND purpose IN ('machine_enroll','machine_connect'))
  OR (g.family='setup' AND purpose='setup_redeem') OR (g.family='pat' AND purpose='pat_access')) THEN RETURN; END IF;
 PERFORM 1 FROM public.accounts WHERE id=g.local_account FOR SHARE;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT b.user_id INTO uid FROM public.authority_bindings b JOIN public.users u ON u.id=b.user_id AND u.account_id=b.account_id
 WHERE b.account_id=g.local_account AND b.subject=g.sponsor AND NOT b.disabled AND NOT b.conflicted
   AND NOT u.blocked AND NOT u.pending_approval AND NOT u.is_service_user AND u.role=b.approved_role FOR SHARE OF b,u;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT q.deadline INTO bound FROM credential_v2.eligible q WHERE q.credential=g.credential AND q.user_id=uid;
 IF NOT FOUND
  OR EXISTS (SELECT FROM public.issuer_fence f WHERE f.stream_id=g.stream AND f.scope='peer' AND f.target=g.peer_hash)
  OR (g.family<>'pat' AND NOT EXISTS (SELECT FROM credential_v2.peer_owners o WHERE o.machine AND o.peer_hash=g.peer_hash))
  THEN RETURN; END IF;
 -- Serializes use, local retirement and both sides of a setup handshake.
 PERFORM 1 FROM credential_v2.grants WHERE credential=cid OR (credential=g.link AND purpose<>'machine_connect')
 ORDER BY credential FOR UPDATE;
 IF EXISTS (SELECT FROM credential_v2.retired r WHERE r.credential=cid OR (r.credential=g.link AND purpose<>'machine_connect'))
 THEN RETURN; END IF;
 IF g.link IS NOT NULL AND purpose<>'machine_connect' THEN
  SELECT * INTO partner FROM credential_v2.grants p WHERE p.credential=g.link AND p.link=g.credential
   AND p.family<>g.family AND p.deployment=g.deployment AND p.stream=g.stream AND p.arm=g.arm
   AND p.account=g.account AND p.sponsor=g.sponsor AND p.target=g.target AND p.subject_revision=g.subject_revision
   AND p.peer_hash=g.peer_hash AND p.device_hash=g.device_hash AND p.valid_until>clock_timestamp();
  IF NOT FOUND THEN RETURN; END IF;
  SELECT q.deadline INTO partner_bound FROM credential_v2.eligible q WHERE q.credential=partner.credential AND q.user_id=uid;
  IF NOT FOUND OR (purpose='machine_enroll' AND NOT EXISTS(SELECT FROM credential_v2.operations o JOIN credential_v2.receipts r USING(operation,credential,decision)
   WHERE o.credential=partner.credential AND o.action='setup_redeem' AND o.outcome='committed')) THEN RETURN; END IF;
 END IF;
 IF purpose='machine_connect' AND NOT EXISTS(SELECT FROM credential_v2.machines m
   JOIN credential_v2.operations o ON o.operation=m.enrollment AND o.credential=m.credential
   JOIN credential_v2.receipts r ON r.operation=o.operation AND r.decision=o.decision AND r.credential=o.credential
   JOIN credential_v2.outbox a ON a.operation=o.operation AND a.decision=o.decision AND a.credential=o.credential
   WHERE m.credential=cid AND o.action='machine_enroll' AND o.outcome='committed' AND a.outcome='committed')
 THEN RETURN; END IF;
 IF g.family='pat' THEN
  PERFORM 1 FROM public.peers p WHERE p.id=pat_peer AND p.account_id=g.local_account AND p.user_id=uid FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
 END IF;
 RETURN QUERY SELECT s.cursor,s.digest,least(g.valid_until,partner.valid_until,s.deadline,bound,partner_bound),
 (g.family='pat' AND EXISTS (SELECT FROM public.authority_live_peers lp WHERE lp.peer_id=pat_peer AND lp.account_id=g.local_account))
 FROM public.issuer_live_scope s WHERE s.stream_id=g.stream AND s.deployment_id=g.deployment AND s.org_id=org
  AND s.issuer=issuer_id AND s.epoch=expected_epoch AND s.audience='netbird-cli';
END$$;
REVOKE ALL ON FUNCTION credential_v2.guard FROM PUBLIC;
-- Commit both byte-level and normalized request identities before disclosure.
CREATE TABLE credential_v2.submissions (
 operation uuid PRIMARY KEY,credential uuid NOT NULL,wire_sha256 credential_v2.sha NOT NULL UNIQUE,
 proof_sha256 credential_v2.sha NOT NULL,client_sha256 credential_v2.sha NOT NULL,
 FOREIGN KEY(operation,credential) REFERENCES credential_v2.operations(operation,credential)
);
CREATE TABLE credential_v2.dispositions (
 operation uuid PRIMARY KEY REFERENCES credential_v2.submissions,credential uuid NOT NULL,
 decision uuid NOT NULL UNIQUE,disposition text NOT NULL CHECK(disposition IN ('approved','denied')),
 audit_sha256 credential_v2.sha NOT NULL,recorded_ms bigint NOT NULL CHECK(recorded_ms>0),
 received timestamptz NOT NULL DEFAULT clock_timestamp(),
 lookup_wire bytea NOT NULL CHECK(octet_length(lookup_wire) BETWEEN 1 AND 4096),
 reply_wire bytea NOT NULL CHECK(octet_length(reply_wire) BETWEEN 1 AND 4096),
 signer_sha256 credential_v2.sha NOT NULL,signature text NOT NULL CHECK(signature ~ '^[A-Za-z0-9_-]{86}$'),
 FOREIGN KEY(operation,credential) REFERENCES credential_v2.operations(operation,credential)
);
ALTER TABLE credential_v2.submissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE credential_v2.dispositions ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON credential_v2.submissions USING (credential_v2.enrolled(credential));
CREATE POLICY own ON credential_v2.dispositions USING (credential_v2.enrolled(credential));
CREATE VIEW credential_v2.owner_history AS
 SELECT o.operation,o.action,o.outcome AS local_outcome,o.revision,s.credential,s.client_sha256,
  s.wire_sha256,o.request_hash AS owner_request_sha256,s.proof_sha256,
  d.decision,d.disposition,d.audit_sha256,d.recorded_ms,d.received,d.lookup_wire,d.reply_wire,d.signer_sha256,d.signature
 FROM credential_v2.operations o JOIN credential_v2.submissions s USING(operation,credential)
 LEFT JOIN credential_v2.dispositions d USING(operation,credential);
COMMIT;
