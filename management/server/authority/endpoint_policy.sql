-- endpoint_policy.sql|management/server/authority/endpoint_policy.sql|rev 2.1.0
-- Optional, once on the fenced writer before activating endpointPolicy 1.
-- Only Management receives SELECT, INSERT, UPDATE on this bounded projection.
CREATE TABLE authority_endpoint_current (
 peer_key text PRIMARY KEY,
 deployment_digest text NOT NULL CHECK(length(deployment_digest)=64),
 connection_id bytea NOT NULL CHECK(octet_length(connection_id)=32),
 boot_digest bytea NOT NULL CHECK(octet_length(boot_digest)=32),
 challenge bytea NOT NULL UNIQUE CHECK(octet_length(challenge)=32),
 sequence bigint NOT NULL CHECK(sequence>0),
 serial bigint NOT NULL CHECK(serial>=0),
 cursor_floor bigint NOT NULL CHECK(cursor_floor>0),
 epoch bigint NOT NULL CHECK(epoch>0),
 map_digest bytea NOT NULL CHECK(octet_length(map_digest)=32),
 frame_digest bytea NOT NULL CHECK(octet_length(frame_digest)=32),
 deadline timestamptz NOT NULL,
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 applied_at timestamptz,
 last_receipt bytea CHECK(octet_length(last_receipt)=32),
 last_applied_at timestamptz
);
REVOKE ALL ON authority_endpoint_current FROM PUBLIC;
