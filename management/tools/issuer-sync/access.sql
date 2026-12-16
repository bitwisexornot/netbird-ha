-- access.sql|management/tools/issuer-sync/access.sql|rev 4.1.0
-- Optional one-time capability roles. Apply as database owner with CREATEROLE
-- on a dedicated Management cluster, after commissioning. Grant these
-- NOLOGIN roles only to the separate service identities in the operator guide.
BEGIN;
SET LOCAL search_path=pg_catalog,public;
CREATE ROLE netbranch_stream_init NOLOGIN;
CREATE ROLE netbranch_stream_reader NOLOGIN;
CREATE ROLE netbranch_stream_check NOLOGIN;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
-- The site may have revoked the default database CONNECT grant from PUBLIC.
-- Scope authorization to the database being commissioned, never a cluster.
DO $acl$
BEGIN
 EXECUTE format('GRANT CONNECT ON DATABASE %I TO netbranch_stream_init,netbranch_stream_reader,netbranch_stream_check', current_database());
END $acl$;
GRANT USAGE ON SCHEMA public TO netbranch_stream_init,netbranch_stream_reader,netbranch_stream_check;
GRANT SELECT ON authority_site,authority_deployment,issuer_scope TO netbranch_stream_init,netbranch_stream_reader;
GRANT SELECT ON authority_groups,issuer_group_map TO netbranch_stream_init;
GRANT INSERT,UPDATE(anchor_digest) ON issuer_scope TO netbranch_stream_init;
GRANT INSERT,UPDATE(group_id) ON issuer_group_map TO netbranch_stream_init;

GRANT SELECT,INSERT ON issuer_events,issuer_observed,issuer_generation,issuer_subject,
 issuer_fence,issuer_members,issuer_outbox,issuer_snapshot,issuer_pages TO netbranch_stream_reader;
GRANT INSERT ON issuer_evidence TO netbranch_stream_reader;
GRANT UPDATE(cursor,digest,head_cursor,head_digest,issued_ms,expires_ms,deadline,
 acknowledged,blocked,fault,last_apply,last_ack) ON issuer_scope TO netbranch_stream_reader;
GRANT UPDATE(digest) ON issuer_observed TO netbranch_stream_reader;
GRANT UPDATE(retired) ON issuer_generation TO netbranch_stream_reader;
GRANT UPDATE(revision,digest,complete,mapped,mapping_version,member_count) ON issuer_subject TO netbranch_stream_reader;
GRANT UPDATE(recorded_ms,receipt) ON issuer_outbox TO netbranch_stream_reader;
GRANT DELETE ON issuer_members,issuer_snapshot TO netbranch_stream_reader;
GRANT UPDATE(stream_id) ON issuer_snapshot TO netbranch_stream_reader;
GRANT UPDATE(content) ON issuer_pages TO netbranch_stream_reader;
GRANT SELECT ON issuer_peer_bindings,authority_leases,authority_receipts,authority_notifications TO netbranch_stream_reader;
GRANT SELECT(id,network_serial),UPDATE(network_serial) ON accounts TO netbranch_stream_reader;
GRANT UPDATE(deadline,revision,dirty,withdrawn_at) ON authority_leases TO netbranch_stream_reader;
GRANT UPDATE(outcome,resolved_at) ON authority_receipts TO netbranch_stream_reader;
GRANT INSERT,UPDATE(revision) ON authority_notifications TO netbranch_stream_reader;

GRANT SELECT ON issuer_scope,issuer_live_scope,issuer_live_subject,issuer_generation,
 issuer_group_map,issuer_members,issuer_fence,authority_live_peers TO netbranch_stream_check;
-- PostgreSQL locking clauses require UPDATE on at least one column. This
-- column has no policy meaning and is never consulted for authorization.
GRANT UPDATE(authorization_lock) ON issuer_scope TO netbranch_stream_check;
GRANT SELECT,INSERT ON issuer_sponsors TO netbranch_stream_init;
GRANT SELECT ON issuer_sponsors TO netbranch_stream_reader;
GRANT UPDATE(resolve_after,resolve_attempts) ON issuer_subject TO netbranch_stream_reader;
GRANT SELECT,INSERT,UPDATE ON issuer_disclosure TO netbranch_stream_reader;
GRANT SELECT ON issuer_live_sponsor TO netbranch_stream_check;
COMMIT;
