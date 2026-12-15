-- schema.sql|management/server/issuerstate/schema.sql|rev 2.0.0
-- Installed once by the offline upgrade in the Management writer database.
CREATE TABLE issuer_scope (
 stream_id uuid PRIMARY KEY,
 deployment_id uuid NOT NULL,
 org_id uuid NOT NULL,
 issuer text NOT NULL,
 audience text NOT NULL UNIQUE,
 epoch bigint NOT NULL CHECK(epoch>0),
 cursor bigint NOT NULL DEFAULT 0 CHECK(cursor>=0),
 digest text NOT NULL DEFAULT repeat('0',64),
 head_cursor bigint NOT NULL DEFAULT 0 CHECK(head_cursor>=cursor),
 head_digest text NOT NULL DEFAULT repeat('0',64),
 issued_ms bigint NOT NULL DEFAULT 0,
 expires_ms bigint NOT NULL DEFAULT 0,
 deadline timestamptz NOT NULL DEFAULT '-infinity',
 acknowledged bigint NOT NULL DEFAULT 0 CHECK(acknowledged<=cursor),
 blocked boolean NOT NULL DEFAULT true,
 fault boolean NOT NULL DEFAULT false,
 anchor_digest text NOT NULL DEFAULT '',
 reader_leaf text UNIQUE,
 last_apply timestamptz,
 last_ack timestamptz,
 authorization_lock boolean NOT NULL DEFAULT false
);
CREATE TABLE issuer_events (
 stream_id uuid NOT NULL REFERENCES issuer_scope,
 cursor bigint NOT NULL CHECK(cursor>0),
 digest text NOT NULL,
 event_id uuid NOT NULL, operation_id uuid NOT NULL,
 scope text NOT NULL, reason text NOT NULL, subject uuid, target text NOT NULL,
 revision bigint NOT NULL, effective_ms bigint NOT NULL,
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(stream_id,cursor), UNIQUE(stream_id,event_id)
);
CREATE INDEX issuer_operation ON issuer_events(stream_id,operation_id);
CREATE TABLE issuer_generation (
 stream_id uuid NOT NULL REFERENCES issuer_scope,
 correlation text NOT NULL, subject uuid NOT NULL,
 revision bigint NOT NULL, entitlement text NOT NULL, horizon_ms bigint NOT NULL,
 complete boolean NOT NULL, retired boolean NOT NULL DEFAULT false,
 PRIMARY KEY(stream_id,correlation)
);
CREATE INDEX issuer_owner ON issuer_generation(stream_id,subject);
CREATE TABLE issuer_subject (
 stream_id uuid NOT NULL REFERENCES issuer_scope,
 subject uuid NOT NULL, revision bigint NOT NULL,
 digest text NOT NULL, complete boolean NOT NULL, mapped boolean NOT NULL DEFAULT false,
 mapping_version bigint NOT NULL DEFAULT 0, member_count bigint NOT NULL DEFAULT 0,
 PRIMARY KEY(stream_id,subject)
);
CREATE TABLE issuer_members (
 stream_id uuid NOT NULL, subject uuid NOT NULL,
 connector_id uuid NOT NULL,resource_id uuid NOT NULL,label_sha256 text NOT NULL,
 PRIMARY KEY(stream_id,subject,resource_id), UNIQUE(stream_id,subject,label_sha256),
 FOREIGN KEY(stream_id,subject) REFERENCES issuer_subject
);
CREATE TABLE issuer_group_map (
 stream_id uuid NOT NULL REFERENCES issuer_scope, account_id text NOT NULL,
 connector_id uuid NOT NULL, resource_id uuid NOT NULL, mapping_version bigint NOT NULL CHECK(mapping_version>0),
 label_sha256 text NOT NULL, group_id text NOT NULL REFERENCES authority_groups(group_id),
 PRIMARY KEY(stream_id,account_id,resource_id), UNIQUE(stream_id,account_id,group_id),
 UNIQUE(stream_id,account_id,label_sha256)
);
CREATE TABLE issuer_peer_bindings (peer_sha256 text PRIMARY KEY, subject uuid NOT NULL);
CREATE TABLE issuer_fence (
 stream_id uuid NOT NULL REFERENCES issuer_scope, scope text NOT NULL,
 target text NOT NULL, subject uuid, reason text NOT NULL,
 revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0),
 PRIMARY KEY(stream_id,scope,target,reason,revision)
);
CREATE TABLE issuer_outbox (
 stream_id uuid NOT NULL REFERENCES issuer_scope, cursor bigint NOT NULL,
 digest text NOT NULL, operation_id uuid NOT NULL UNIQUE,
 recorded_ms bigint, receipt bytea,
 PRIMARY KEY(stream_id,cursor),CHECK((recorded_ms IS NULL)=(receipt IS NULL))
);
CREATE TABLE issuer_evidence (
 stream_id uuid NOT NULL REFERENCES issuer_scope, request_sha256 text NOT NULL,
 response_sha256 text NOT NULL, action text NOT NULL, received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 response_signature text NOT NULL CHECK(length(response_signature)=86), signing_sha256 text NOT NULL, client_sha256 text NOT NULL,
 envelope bytea NOT NULL, PRIMARY KEY(stream_id,request_sha256,response_sha256)
);
CREATE TABLE issuer_observed (
 stream_id uuid NOT NULL REFERENCES issuer_scope, cursor bigint NOT NULL,
 digest text NOT NULL, PRIMARY KEY(stream_id,cursor)
);
CREATE TABLE issuer_snapshot (
 stream_id uuid PRIMARY KEY REFERENCES issuer_scope,
 operation_id uuid NOT NULL UNIQUE,
 started_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE issuer_pages (
 stream_id uuid NOT NULL REFERENCES issuer_scope, operation_id uuid NOT NULL,
 page bigint NOT NULL CHECK(page>=0 AND page<4096), content bytea NOT NULL,
 PRIMARY KEY(stream_id,operation_id,page)
);
CREATE VIEW issuer_live_scope AS
SELECT s.* FROM issuer_scope s
 JOIN authority_deployment d ON d.id AND d.active AND d.deployment_id=s.deployment_id AND d.organization_id=s.org_id
 JOIN authority_site site ON site.singleton AND site.issuer=s.issuer AND site.version=2
 WHERE CASE s.audience WHEN 'netbird-cli' THEN d.cli_stream=s.stream_id
       WHEN 'netbird-dashboard' THEN d.dashboard_stream=s.stream_id ELSE true END
 AND NOT s.blocked AND NOT s.fault AND s.cursor>0
 AND s.cursor=s.acknowledged AND s.cursor=s.head_cursor AND s.digest=s.head_digest
 AND s.deadline>clock_timestamp() AND s.issued_ms<=extract(epoch FROM clock_timestamp())*1000
 AND s.expires_ms>extract(epoch FROM clock_timestamp())*1000 AND s.expires_ms-s.issued_ms BETWEEN 1 AND 15000
 AND NOT EXISTS (SELECT 1 FROM issuer_fence f WHERE f.stream_id=s.stream_id AND f.scope IN ('application','resource'));
CREATE VIEW issuer_live_subject AS
SELECT q.*, b.account_id,b.user_id FROM issuer_subject q JOIN issuer_live_scope s USING (stream_id)
 JOIN authority_bindings b ON b.subject=q.subject AND NOT b.disabled
 WHERE q.complete AND q.mapped AND q.member_count BETWEEN 0 AND 64
 AND NOT EXISTS (SELECT 1 FROM issuer_fence f WHERE f.stream_id=q.stream_id AND f.scope='subject' AND f.subject=q.subject)
 AND q.member_count=(SELECT count(*) FROM issuer_members m
    JOIN issuer_group_map g ON g.stream_id=m.stream_id AND g.account_id=b.account_id AND g.resource_id=m.resource_id
     AND g.connector_id=m.connector_id AND g.label_sha256=m.label_sha256 AND g.mapping_version=q.mapping_version
    JOIN authority_groups ag ON ag.group_id=g.group_id AND ag.account_id=g.account_id
     AND encode(sha256(convert_to(ag.label,'UTF8')),'hex')=m.label_sha256
    WHERE m.stream_id=q.stream_id AND m.subject=q.subject);
ALTER TABLE authority_leases ADD COLUMN issuer_stream_id uuid REFERENCES issuer_scope,
 ADD COLUMN issuer_revision bigint, ADD COLUMN issuer_token text, ADD COLUMN issuer_signer text;
ALTER VIEW authority_live_peers RENAME TO authority_local_peers;
CREATE VIEW authority_live_peers AS
SELECT p.peer_id,p.peer_key,p.account_id,p.deadline,least(p.deadline,s.deadline) AS policy_deadline
 FROM authority_local_peers p JOIN authority_leases l ON l.peer_key=p.peer_key
 JOIN issuer_live_scope s ON s.stream_id=l.issuer_stream_id AND s.audience='netbird-cli'
 JOIN issuer_live_subject q ON q.stream_id=s.stream_id AND q.subject=l.subject AND q.revision=l.issuer_revision
 WHERE l.issuer_token IS NOT NULL AND l.issuer_signer IS NOT NULL AND NOT EXISTS (
   SELECT 1 FROM issuer_fence f WHERE f.stream_id=s.stream_id AND f.scope='peer'
   AND f.subject=l.subject AND f.target=encode(sha256(convert_to('netbird-ha/v1/resource-peer','UTF8')
                 || decode('00','hex') || decode(l.peer_key,'base64')),'hex')
 );
