-- resource_dispatch.sql|management/server/resourcegate/resource_dispatch.sql|rev 4.1.0
-- Install on an empty database as the commissioning owner.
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
  policy_sha256 text CHECK(policy_sha256 ~ '^[0-9a-f]{64}$'),
  owner_request_sha256 text CHECK(owner_request_sha256 ~ '^[0-9a-f]{64}$'),
  decision_id uuid UNIQUE,
  decision_request_sha256 text CHECK(decision_request_sha256 ~ '^[0-9a-f]{64}$'),
  decision_reply_sha256 text CHECK(decision_reply_sha256 ~ '^[0-9a-f]{64}$'),
  decision_signature text CHECK(decision_signature ~ '^[A-Za-z0-9_-]{86}$'),
  decision_signer text CHECK(decision_signer ~ '^[0-9a-f]{64}$'),
  decision_expires_ms bigint CHECK(decision_expires_ms>0),
  backend_operation uuid UNIQUE,
  application_receipt text CHECK(length(application_receipt) BETWEEN 1 AND 256),
  application_receipt_id uuid UNIQUE,
  application_disposition text CHECK(application_disposition IN ('committed','refused')),
  CONSTRAINT decision_evidence_complete CHECK (
    num_nonnulls(decision_id,decision_request_sha256,decision_reply_sha256,decision_signature,
                 decision_signer,decision_expires_ms) IN (0,6)
    AND (decision_id IS NULL OR (phase <> 'reserved' AND owner_request_sha256 IS NOT NULL
        AND decision_sha256 IS NOT NULL AND decision_sha256=owner_request_sha256))
    AND (owner_request_sha256 IS NULL OR phase='reserved' OR decision_id IS NOT NULL)),
  CONSTRAINT application_evidence_complete CHECK (
    num_nonnulls(application_receipt,application_receipt_id,application_disposition) IN (0,3)
    AND (application_receipt IS NULL OR (phase='observed' AND backend_operation IS NOT NULL))
    AND (backend_operation IS NULL OR phase <> 'observed' OR application_receipt IS NOT NULL)),
  management_issued_ms bigint,
  management_signature bytea,
  phase_until_ms bigint,
  CONSTRAINT reservation_evidence_complete CHECK (
    num_nonnulls(management_issued_ms,management_signature,phase_until_ms) IN (0,3)
    AND (management_signature IS NULL OR (
         octet_length(management_signature)=64
         AND encode(sha256(management_signature),'hex')=proof_sha256
         AND management_issued_ms>0 AND management_issued_ms<phase_until_ms
         AND phase_until_ms<=expires_ms AND (phase<>'reserved' OR phase_until_ms=expires_ms)
         AND expires_ms-management_issued_ms<=5000))),
    PRIMARY KEY(deployment_id,resource_id,operation_id),
    CHECK ((phase='reserved')=(dispatched_at IS NULL)),
    CHECK ((phase='observed')=(observed_status IS NOT NULL)),
    CHECK ((phase='observed')=(observed_at IS NOT NULL)),
    CHECK (observed_status IS NULL OR (observed_status BETWEEN 200 AND 599))
);
REVOKE ALL ON resource_dispatch FROM PUBLIC;
