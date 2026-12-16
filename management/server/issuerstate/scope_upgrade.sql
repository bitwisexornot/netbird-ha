-- scope_upgrade.sql|management/server/issuerstate/scope_upgrade.sql|rev 4.0.0
-- Run once inside an offline transaction. A previous writer has no proof
-- that its CLI assertion was signed for this peer. Preserve every receipt.
DO $upgrade$
BEGIN
 IF EXISTS (SELECT FROM authority_receipts WHERE outcome='pending') THEN
   RAISE EXCEPTION 'reconcile pending admission before scoped migration';
 END IF;
END $upgrade$;
ALTER TABLE authority_leases ADD COLUMN issuer_peer_sha256 text
 CHECK(issuer_peer_sha256 ~ '^[a-f0-9]{64}$' AND issuer_peer_sha256<>repeat('0',64));
WITH retired AS (
 UPDATE authority_leases SET deadline=NULL,revision=revision+1,dirty=true,
   withdrawn_at=greatest(withdrawn_at,floor(extract(epoch FROM clock_timestamp()))::bigint)
 WHERE deadline IS NOT NULL RETURNING account_id
), changed AS (
 UPDATE accounts SET network_serial=network_serial+1 WHERE id IN(SELECT account_id FROM retired)
 RETURNING id,network_serial
) INSERT INTO authority_notifications(account_id,revision) SELECT id,network_serial FROM changed
 ON CONFLICT(account_id) DO UPDATE SET revision=greatest(authority_notifications.revision,excluded.revision);

-- A key compromise is not a stream suspension. A portal grant or registry
-- retirement is followed by retirements for its exact generations. Resource
-- suspension applies only to a dedicated resource stream.
CREATE OR REPLACE VIEW issuer_live_scope AS
SELECT s.* FROM issuer_scope s
 JOIN authority_deployment d ON d.id AND d.active AND d.deployment_id=s.deployment_id AND d.organization_id=s.org_id
 JOIN authority_site site ON site.singleton AND site.issuer=s.issuer AND site.version=2
 WHERE CASE s.audience WHEN 'netbird-cli' THEN d.cli_stream=s.stream_id
       WHEN 'netbird-dashboard' THEN d.dashboard_stream=s.stream_id ELSE true END
 AND NOT s.blocked AND NOT s.fault AND s.cursor>0
 AND s.cursor=s.acknowledged AND s.cursor=s.head_cursor AND s.digest=s.head_digest
 AND s.deadline>clock_timestamp() AND s.issued_ms<=extract(epoch FROM clock_timestamp())*1000
 AND s.expires_ms>extract(epoch FROM clock_timestamp())*1000 AND s.expires_ms-s.issued_ms BETWEEN 1 AND 15000
 AND NOT EXISTS (SELECT FROM issuer_fence f WHERE f.stream_id=s.stream_id AND
   ((f.scope='application' AND f.reason IN ('scope_suspended','organization_disabled')) OR
    (f.scope='resource' AND f.reason='resource_withdrawn' AND s.audience LIKE 'netbird-proxy-%')));

CREATE OR REPLACE VIEW authority_live_peers AS
SELECT p.peer_id,p.peer_key,p.account_id,p.deadline,least(p.deadline,s.deadline) AS policy_deadline
 FROM authority_local_peers p JOIN authority_leases l ON l.peer_key=p.peer_key
 JOIN issuer_live_scope s ON s.stream_id=l.issuer_stream_id AND s.audience='netbird-cli'
 JOIN issuer_live_subject q ON q.stream_id=s.stream_id AND q.subject=l.subject AND q.revision=l.issuer_revision
 JOIN issuer_generation g ON g.stream_id=s.stream_id AND g.correlation=l.issuer_token
   AND g.subject=l.subject AND g.revision=q.revision AND g.entitlement=q.digest
   AND g.complete AND NOT g.retired AND g.horizon_ms>extract(epoch FROM clock_timestamp())*1000
   AND g.horizon_ms>=extract(epoch FROM p.deadline)*1000
 WHERE l.issuer_signer IS NOT NULL
 AND l.issuer_peer_sha256=encode(sha256(convert_to('netbird-ha/v1/resource-peer','UTF8')
                 || decode('00','hex') || decode(l.peer_key,'base64')),'hex')
 AND NOT EXISTS (
   SELECT FROM issuer_fence f WHERE f.stream_id=s.stream_id AND (
     (f.scope='peer' AND f.subject=l.subject AND f.target=l.issuer_peer_sha256)
     OR (f.scope IN ('application','signer') AND f.reason='signer_withdrawn' AND f.target=l.issuer_signer)
   ));
