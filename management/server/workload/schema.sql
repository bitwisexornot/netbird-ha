-- schema.sql|management/server/workload/schema.sql|rev 2.0.0
-- Run once as the offline Management schema owner, after issuer state v2.
BEGIN;
SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog,public;
SELECT pg_advisory_xact_lock(hashtextextended('netbranch/credential/v1',0));
DO $$BEGIN
 IF NOT EXISTS (SELECT FROM public.authority_site WHERE version=2) OR pg_is_in_recovery() THEN
  RAISE EXCEPTION 'active generation 2 writer required';
 END IF;
END$$;
CREATE SCHEMA credential_v2;
REVOKE ALL ON SCHEMA credential_v2 FROM PUBLIC;
CREATE DOMAIN credential_v2.sha AS text COLLATE "C"
 CHECK (VALUE ~ '^[0-9a-f]{64}$' AND VALUE<>repeat('0',64));
CREATE TABLE credential_v2.accounts (
 deployment uuid NOT NULL, account uuid PRIMARY KEY, local_account text UNIQUE NOT NULL REFERENCES public.accounts(id),
 UNIQUE(deployment,account,local_account)
);
CREATE TABLE credential_v2.grants (
 credential uuid PRIMARY KEY, executor name NOT NULL, profile_sha256 credential_v2.sha NOT NULL, posture credential_v2.sha NOT NULL, deployment uuid NOT NULL, stream uuid NOT NULL, account uuid NOT NULL, local_account text NOT NULL,
 family text NOT NULL CHECK(family IN ('machine','setup','pat')), sponsor uuid NOT NULL REFERENCES public.authority_bindings(subject),
 revision bigint NOT NULL CHECK(revision>0), subject_revision bigint NOT NULL CHECK(subject_revision>0),
 arm text NOT NULL CHECK (arm IN ('A','B')), target uuid NOT NULL, link uuid UNIQUE, device_hash credential_v2.sha NOT NULL,
 peer_hash credential_v2.sha, enrolled_at timestamptz NOT NULL,valid_until timestamptz NOT NULL,
 envelope credential_v2.sha NOT NULL UNIQUE,proof credential_v2.sha NOT NULL UNIQUE,scope credential_v2.sha NOT NULL UNIQUE,
 local_rights credential_v2.sha NOT NULL, issuer_policy credential_v2.sha NOT NULL UNIQUE,
 review_a uuid NOT NULL UNIQUE,review_b uuid NOT NULL UNIQUE,step_up credential_v2.sha NOT NULL UNIQUE,
 CHECK(review_a<>review_b AND link IS DISTINCT FROM credential),
 CHECK((family='pat' AND peer_hash IS NULL AND link IS NULL) OR
       (family='setup' AND peer_hash IS NOT NULL AND link IS NOT NULL) OR (family='machine' AND peer_hash IS NOT NULL)),
 CHECK(valid_until>enrolled_at AND isfinite(valid_until) AND valid_until-enrolled_at<=
       CASE family WHEN 'pat' THEN interval '1 hour' WHEN 'setup' THEN interval '15 minutes' ELSE interval '24 hours' END),
 FOREIGN KEY(deployment,account,local_account) REFERENCES credential_v2.accounts(deployment,account,local_account),
 UNIQUE(credential,revision)
);
CREATE UNIQUE INDEX machine_per_peer ON credential_v2.grants(peer_hash) WHERE family='machine';
CREATE UNIQUE INDEX machine_recipient ON credential_v2.grants(target) WHERE family='machine';
-- Persistent family exclusion across both writers, including concurrent
-- claims. A deleted human peer or retired machine cannot change its class.
LOCK TABLE public.peers IN SHARE ROW EXCLUSIVE MODE;
CREATE TABLE credential_v2.peer_owners (
 peer_hash credential_v2.sha PRIMARY KEY,
 machine boolean NOT NULL
);
INSERT INTO credential_v2.peer_owners
 SELECT DISTINCT encode(sha256(convert_to('netbranch/resource-peer','UTF8')
  || decode('00','hex') || decode(key,'base64')),'hex'),false FROM public.peers;
CREATE FUNCTION credential_v2.claim_peer() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE h text; is_machine boolean:=TG_TABLE_SCHEMA='credential_v2';
BEGIN
 IF is_machine THEN
  IF NEW.peer_hash IS NULL THEN RETURN NEW; END IF;
  h:=NEW.peer_hash;
 ELSE
  h:=encode(sha256(convert_to('netbranch/resource-peer','UTF8') || decode('00','hex')
    || decode(NEW.key,'base64')),'hex');
 END IF;
 INSERT INTO credential_v2.peer_owners AS o(peer_hash,machine) VALUES(h,is_machine)
 ON CONFLICT(peer_hash) DO UPDATE SET machine=o.machine WHERE o.machine=excluded.machine;
 IF NOT FOUND THEN RAISE EXCEPTION 'peer identity class conflict' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END$$;
CREATE TRIGGER preserve_peer_class BEFORE INSERT OR UPDATE OF key ON public.peers
 FOR EACH ROW EXECUTE FUNCTION credential_v2.claim_peer();
CREATE TRIGGER preserve_peer_class BEFORE INSERT ON credential_v2.grants
 FOR EACH ROW EXECUTE FUNCTION credential_v2.claim_peer();
CREATE TABLE credential_v2.review_operations (
 operation uuid PRIMARY KEY, credential uuid NOT NULL REFERENCES credential_v2.grants, slot smallint NOT NULL CHECK(slot IN (1,2)),
 UNIQUE(credential,slot)
);
CREATE FUNCTION credential_v2.review() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 INSERT INTO credential_v2.review_operations VALUES(NEW.review_a,NEW.credential,1),(NEW.review_b,NEW.credential,2);
 RETURN NEW;
END$$;
CREATE TRIGGER record_reviews AFTER INSERT ON credential_v2.grants FOR EACH ROW EXECUTE FUNCTION credential_v2.review();
CREATE TABLE credential_v2.verifiers (
 credential uuid PRIMARY KEY REFERENCES credential_v2.grants, key_id uuid NOT NULL, verifier credential_v2.sha NOT NULL UNIQUE
);
CREATE TABLE credential_v2.retired (
 credential uuid PRIMARY KEY REFERENCES credential_v2.grants, when_utc timestamptz NOT NULL DEFAULT clock_timestamp(),
 reason text NOT NULL CHECK(reason IN ('suspended','revoked','issuer','lost','replacement'))
);
CREATE TABLE credential_v2.challenges (
 operation uuid PRIMARY KEY,credential uuid NOT NULL REFERENCES credential_v2.grants,
 challenge credential_v2.sha NOT NULL UNIQUE,until_utc timestamptz NOT NULL,spent boolean NOT NULL DEFAULT false
);
CREATE INDEX challenge_cleanup ON credential_v2.challenges(until_utc);
CREATE TABLE credential_v2.operations (
 operation uuid PRIMARY KEY,credential uuid NOT NULL,revision bigint NOT NULL,action text NOT NULL,
 commitment credential_v2.sha NOT NULL UNIQUE, request_hash credential_v2.sha NOT NULL UNIQUE,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),decision uuid UNIQUE, until_utc timestamptz,
 outcome text NOT NULL DEFAULT 'pending' CHECK(outcome IN ('pending','committed','unconfirmed')),
 CHECK(action IN ('machine_enroll','machine_connect','setup_redeem','pat_access')),
 CHECK((outcome='committed')=(decision IS NOT NULL AND until_utc IS NOT NULL)),
 FOREIGN KEY(credential,revision) REFERENCES credential_v2.grants(credential,revision),UNIQUE(operation,credential)
);
-- An uncertain enrollment or redemption never reopens after a process failure.
CREATE UNIQUE INDEX one_original ON credential_v2.operations(credential) WHERE action IN ('setup_redeem','machine_enroll');
CREATE UNIQUE INDEX one_running ON credential_v2.operations(credential) WHERE outcome IN ('pending','unconfirmed');
CREATE TABLE credential_v2.receipts (
 operation uuid PRIMARY KEY, credential uuid NOT NULL, decision uuid UNIQUE NOT NULL,
 wire_sha256 credential_v2.sha NOT NULL, reply_sha256 credential_v2.sha NOT NULL,
 client_sha256 credential_v2.sha NOT NULL, signer_sha256 credential_v2.sha NOT NULL,
 signature text NOT NULL CHECK(signature ~ '^[A-Za-z0-9_-]{86}$'),
 FOREIGN KEY(operation,credential) REFERENCES credential_v2.operations(operation,credential),
 FOREIGN KEY(decision) REFERENCES credential_v2.operations(decision)
);
CREATE TABLE credential_v2.machines (
 credential uuid PRIMARY KEY REFERENCES credential_v2.grants,
 enrollment uuid UNIQUE NOT NULL,latest uuid UNIQUE NOT NULL, deadline timestamptz NOT NULL,
 FOREIGN KEY(enrollment,credential) REFERENCES credential_v2.operations(operation,credential),
 FOREIGN KEY(latest,credential) REFERENCES credential_v2.operations(operation,credential)
);
CREATE TABLE credential_v2.budget (
 bucket credential_v2.sha PRIMARY KEY,window_utc timestamptz NOT NULL,hits int NOT NULL
);
CREATE TABLE credential_v2.outbox (
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, credential uuid NOT NULL REFERENCES credential_v2.grants,
 occurred timestamptz NOT NULL DEFAULT clock_timestamp(),operation uuid,action text NOT NULL,
 outcome text NOT NULL, decision uuid,revision bigint NOT NULL
);
CREATE FUNCTION credential_v2.lock_retirement() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM 1 FROM credential_v2.grants WHERE credential=NEW.credential FOR UPDATE;
 RETURN NEW;
END$$;
CREATE TRIGGER lock_retirement BEFORE INSERT ON credential_v2.retired FOR EACH ROW EXECUTE FUNCTION credential_v2.lock_retirement();
CREATE FUNCTION credential_v2.terminal() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 UPDATE credential_v2.machines SET deadline=least(deadline,clock_timestamp()) WHERE credential=NEW.credential;
 INSERT INTO credential_v2.outbox(credential,action,outcome,revision)
 SELECT NEW.credential,'retire',NEW.reason,revision FROM credential_v2.grants WHERE credential=NEW.credential;
 RETURN NEW;
END$$;
CREATE TRIGGER terminal AFTER INSERT ON credential_v2.retired FOR EACH ROW EXECUTE FUNCTION credential_v2.terminal();
CREATE FUNCTION credential_v2.fence() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 INSERT INTO credential_v2.retired(credential,reason)
 SELECT credential,'issuer' FROM credential_v2.grants WHERE stream=NEW.stream_id AND
 ((NEW.scope='peer' AND peer_hash=NEW.target)
 OR (NEW.scope IN ('subject','entitlement') AND sponsor::text=NEW.target)
 OR NEW.scope='application')
 ON CONFLICT DO NOTHING;
 RETURN NEW;
END$$;
CREATE TRIGGER credential_retirement AFTER INSERT ON public.issuer_fence FOR EACH ROW EXECUTE FUNCTION credential_v2.fence();
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA credential_v2 FROM PUBLIC;
CREATE VIEW credential_v2.inventory AS
SELECT g.credential,g.family,g.account,g.sponsor,g.target,g.revision,g.arm,g.valid_until,g.review_a,g.review_b,
 CASE WHEN r.credential IS NOT NULL THEN r.reason WHEN g.valid_until<=clock_timestamp() THEN 'expired'
 WHEN x.outcome IN ('unconfirmed','pending') THEN x.outcome
 WHEN g.family='setup' AND x.outcome='committed' THEN 'consumed' ELSE 'active' END AS state,
 x.operation,x.created_at AS last_attempt,x.decision
 FROM credential_v2.grants g LEFT JOIN credential_v2.retired r USING(credential)
 LEFT JOIN LATERAL (SELECT operation,outcome,decision,created_at FROM credential_v2.operations
 WHERE credential=g.credential ORDER BY created_at DESC LIMIT 1)x ON true;
-- This is only a necessary lease predicate. An endpoint must also bind the
-- current device and peer proof and apply the exact reviewed destination ACL.
CREATE FUNCTION credential_v2.enrolled(id uuid) RETURNS boolean
 LANGUAGE sql SECURITY DEFINER STABLE SET search_path=pg_catalog AS $$
 SELECT EXISTS (SELECT FROM credential_v2.grants g WHERE g.credential=id AND g.executor=session_user)
$$;
REVOKE ALL ON FUNCTION credential_v2.enrolled FROM PUBLIC;
ALTER TABLE credential_v2.grants ENABLE ROW LEVEL SECURITY;
CREATE POLICY install ON credential_v2.grants FOR INSERT WITH CHECK (executor<>session_user);
CREATE POLICY duty ON credential_v2.grants FOR SELECT USING (executor=session_user);
ALTER TABLE credential_v2.retired ENABLE ROW LEVEL SECURITY;
CREATE POLICY stop ON credential_v2.retired FOR INSERT WITH CHECK (reason<>'issuer');
CREATE POLICY retired_duty ON credential_v2.retired FOR SELECT USING (credential_v2.enrolled(credential));
ALTER TABLE credential_v2.verifiers ENABLE ROW LEVEL SECURITY;
CREATE POLICY install ON credential_v2.verifiers FOR INSERT WITH CHECK (true);
CREATE POLICY duty ON credential_v2.verifiers FOR SELECT USING (credential_v2.enrolled(credential));
ALTER TABLE credential_v2.operations ENABLE ROW LEVEL SECURITY;
CREATE POLICY duty ON credential_v2.operations USING (credential_v2.enrolled(credential));
ALTER TABLE credential_v2.challenges ENABLE ROW LEVEL SECURITY;
CREATE POLICY duty ON credential_v2.challenges USING (credential_v2.enrolled(credential));
ALTER TABLE credential_v2.receipts ENABLE ROW LEVEL SECURITY;
CREATE POLICY duty ON credential_v2.receipts FOR INSERT WITH CHECK (credential_v2.enrolled(credential));
ALTER TABLE credential_v2.machines ENABLE ROW LEVEL SECURITY;
CREATE POLICY duty ON credential_v2.machines USING (credential_v2.enrolled(credential));
ALTER TABLE credential_v2.outbox ENABLE ROW LEVEL SECURITY;
CREATE POLICY duty ON credential_v2.outbox FOR INSERT WITH CHECK (
 (action='import' AND outcome='active' AND NOT credential_v2.enrolled(credential))
 OR (action IN ('machine_enroll','machine_connect','setup_redeem','pat_access') AND credential_v2.enrolled(credential)));
CREATE VIEW credential_v2.history AS SELECT * FROM credential_v2.outbox;
-- The owner signs a complete per-credential snapshot for every irreversible
-- effect and disclosure. Only this trigger can turn a negative into a fence.
CREATE TABLE credential_v2.checks (
 credential uuid NOT NULL, operation uuid NOT NULL, sequence bigint NOT NULL CHECK(sequence>0),
 decision uuid NOT NULL, request_hash credential_v2.sha NOT NULL, intent credential_v2.sha NOT NULL,
 active boolean NOT NULL, terminal boolean NOT NULL CHECK(NOT (active AND terminal)),
 issued_ms bigint NOT NULL CHECK(issued_ms>0), expires_ms bigint NOT NULL CHECK(expires_ms>issued_ms AND expires_ms-issued_ms<=2000),
 wire credential_v2.sha NOT NULL UNIQUE, reply credential_v2.sha NOT NULL UNIQUE,
 signer credential_v2.sha NOT NULL, signature text NOT NULL CHECK(length(signature)=86),
 PRIMARY KEY(credential,sequence), FOREIGN KEY(operation,credential) REFERENCES credential_v2.operations(operation,credential)
);
ALTER TABLE credential_v2.checks ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON credential_v2.checks FOR INSERT WITH CHECK (credential_v2.enrolled(credential));
CREATE FUNCTION credential_v2.record_check() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM 1 FROM credential_v2.grants WHERE credential=NEW.credential AND executor=session_user FOR UPDATE;
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM credential_v2.operations o WHERE o.operation=NEW.operation
    AND o.credential=NEW.credential AND o.request_hash=NEW.request_hash AND o.commitment=NEW.intent
    AND (o.decision IS NULL OR o.decision=NEW.decision)) THEN RAISE EXCEPTION 'unbound snapshot'; END IF;
 IF NEW.terminal THEN
    INSERT INTO credential_v2.retired(credential,reason) VALUES(NEW.credential,'issuer') ON CONFLICT DO NOTHING;
    IF EXISTS(SELECT FROM credential_v2.checks WHERE credential=NEW.credential AND sequence=NEW.sequence) THEN RETURN NULL; END IF;
 ELSIF EXISTS (SELECT FROM credential_v2.retired WHERE credential=NEW.credential)
    OR EXISTS (SELECT FROM credential_v2.checks WHERE credential=NEW.credential AND sequence>=NEW.sequence)
 THEN RAISE EXCEPTION 'stale snapshot'; END IF;
 RETURN NEW;
END$$;
REVOKE ALL ON FUNCTION credential_v2.record_check FROM PUBLIC;
CREATE TRIGGER record_check BEFORE INSERT ON credential_v2.checks FOR EACH ROW EXECUTE FUNCTION credential_v2.record_check();

CREATE VIEW credential_v2.eligible AS
 SELECT g.credential,q.user_id,q.deadline
 FROM credential_v2.grants g JOIN public.issuer_live_sponsor q
   ON q.stream_id=g.stream AND q.subject=g.sponsor AND q.subject_revision=g.subject_revision
    AND q.account_id=g.local_account AND q.credential=g.credential AND q.policy_sha256=g.issuer_policy
    AND q.credential_revision=g.revision AND q.peer_sha256 IS NOT DISTINCT FROM g.peer_hash;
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
CREATE VIEW credential_v2.machine_epochs AS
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
 WHERE s.audience='netbranch-cli' AND g.family='machine' AND NOT b.disabled AND NOT b.conflicted
 AND NOT u.blocked AND NOT u.pending_approval AND NOT u.is_service_user
 AND u.role=b.approved_role AND NOT EXISTS (SELECT FROM public.issuer_fence f WHERE f.stream_id=g.stream AND f.scope='peer' AND f.target=g.peer_hash)
 AND m.deadline>clock_timestamp() AND g.valid_until>clock_timestamp()
 AND NOT EXISTS (SELECT FROM credential_v2.retired x WHERE x.credential=g.credential);
-- The gateway receives no UPDATE privilege on issuer_scope, public accounts,
-- grants or reviewer evidence. This function takes shared authority locks in
-- the same order as Management. Retirement must wait for the grant row.
CREATE FUNCTION credential_v2.guard(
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
  AND s.issuer=issuer_id AND s.epoch=expected_epoch AND s.audience='netbranch-cli';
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
