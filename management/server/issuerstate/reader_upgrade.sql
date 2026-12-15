-- reader_upgrade.sql|management/server/issuerstate/reader_upgrade.sql|rev 2.1.0
-- Also included in fresh installs by UpgradeSQL. Install once as the schema owner.
ALTER TABLE issuer_subject ADD COLUMN resolve_after timestamptz NOT NULL DEFAULT statement_timestamp(),
 ADD COLUMN resolve_attempts smallint NOT NULL DEFAULT 0 CHECK(resolve_attempts BETWEEN 0 AND 6);
CREATE INDEX issuer_pending ON issuer_subject(stream_id, resolve_after, subject)
 WHERE complete AND NOT mapped;
-- Separate enrollment and projection. Only the offline commissioning role
-- may bind sponsors. No human generation, subject or active lease is written.
CREATE TABLE issuer_sponsors (
 stream_id uuid NOT NULL REFERENCES issuer_scope, credential uuid PRIMARY KEY,
 subject uuid NOT NULL, policy_sha256 text UNIQUE NOT NULL,
 credential_revision bigint NOT NULL CHECK(credential_revision>0), peer_sha256 text,
 CHECK(policy_sha256 ~ '^[0-9a-f]{64}$' AND policy_sha256<>repeat('0',64)),
 CHECK(peer_sha256 ~ '^[0-9a-f]{64}$' AND peer_sha256<>repeat('0',64))
);
CREATE INDEX issuer_sponsor_peer ON issuer_sponsors(stream_id,peer_sha256);
CREATE TABLE issuer_disclosure (
 credential uuid PRIMARY KEY REFERENCES issuer_sponsors,
 subject_revision bigint NOT NULL CHECK(subject_revision>0),
 retirement_revision bigint NOT NULL CHECK(retirement_revision>=0),
 entitlement_revision bigint NOT NULL CHECK(entitlement_revision>=0),
 entitlement_digest text NOT NULL,
 head_cursor bigint NOT NULL CHECK(head_cursor>0), head_digest text NOT NULL,
 issued_ms bigint NOT NULL CHECK(issued_ms>0),deadline timestamptz NOT NULL,
 active boolean NOT NULL,terminal boolean NOT NULL, mapped_version bigint NOT NULL,
 members jsonb NOT NULL CHECK(jsonb_typeof(members)='array' AND jsonb_array_length(members)<=64),
 request_sha256 text NOT NULL,response_sha256 text NOT NULL,
 CHECK(NOT terminal OR NOT active), CHECK(NOT active OR entitlement_revision>0)
);
CREATE VIEW issuer_live_sponsor AS
 SELECT x.stream_id,x.credential,x.subject,x.policy_sha256,x.credential_revision,x.peer_sha256,
 d.subject_revision,d.entitlement_revision,b.account_id,b.user_id,least(d.deadline,s.deadline) AS deadline
 FROM issuer_sponsors x JOIN issuer_disclosure d USING(credential)
 JOIN issuer_live_scope s ON s.stream_id=x.stream_id AND s.audience='netbird-cli'
 JOIN authority_bindings b ON b.subject=x.subject AND NOT b.disabled AND NOT b.conflicted
 WHERE d.active AND NOT d.terminal AND d.head_cursor=s.cursor AND d.head_digest=s.digest
 AND d.issued_ms<=extract(epoch FROM clock_timestamp())*1000 AND d.deadline>clock_timestamp()
 AND NOT EXISTS (SELECT FROM issuer_fence f WHERE f.stream_id=x.stream_id AND
  ((f.scope='peer' AND f.target=x.peer_sha256) OR (f.scope='subject' AND f.subject=x.subject)))
 AND jsonb_array_length(d.members)=(SELECT count(*) FROM jsonb_to_recordset(d.members)
  m(connector_id uuid,resource_id uuid,label_sha256 text)
  JOIN issuer_group_map g ON g.stream_id=x.stream_id AND g.account_id=b.account_id AND g.resource_id=m.resource_id
    AND g.connector_id=m.connector_id AND g.label_sha256=m.label_sha256 AND g.mapping_version=d.mapped_version
  JOIN authority_groups ag ON ag.group_id=g.group_id AND ag.account_id=b.account_id
    AND encode(sha256(convert_to(ag.label,'UTF8')),'hex')=m.label_sha256);
