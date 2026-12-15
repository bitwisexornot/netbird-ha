-- resource_dispatch.sql|management/server/resourcegate/resource_dispatch.sql|rev 2.0.0
-- Apply once as the Management migration owner. Only the Management RPC may
-- advance the journal. Missing rows never authorize an ambiguous retransmit.
CREATE TABLE resource_dispatch (
    deployment_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    intent_sha256 text NOT NULL CHECK(intent_sha256 ~ '^[0-9a-f]{64}$'),
    proof_sha256 text NOT NULL UNIQUE CHECK(proof_sha256 ~ '^[0-9a-f]{64}$'),
    policy_revision bigint NOT NULL CHECK(policy_revision>0),
    entitlement_revision bigint NOT NULL,
    head_cursor bigint NOT NULL,
    head_digest text NOT NULL,
    expires_ms bigint NOT NULL CHECK(expires_ms>0),
    decision_sha256 text,
    phase text NOT NULL CHECK(phase IN ('reserved','dispatched','observed')),
    observed_status integer,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    dispatched_at timestamptz,
    observed_at timestamptz,
    PRIMARY KEY(deployment_id,resource_id,operation_id),
    CHECK ((phase='reserved')=(dispatched_at IS NULL)),
    CHECK ((phase='observed')=(observed_status IS NOT NULL)),
    CHECK ((phase='observed')=(observed_at IS NOT NULL)),
    CHECK (observed_status IS NULL OR (observed_status BETWEEN 200 AND 599))
);
REVOKE ALL ON resource_dispatch FROM PUBLIC;
