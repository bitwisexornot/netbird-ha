-- resource_evidence.sql|management/server/resourcegate/resource_evidence.sql|rev 2.1.0
-- Apply once after resource_dispatch.sql, with writers fenced. Never backfill
-- an historical row with inferred evidence. Unresolved operations stay spent.
BEGIN;
ALTER TABLE resource_dispatch
  ADD COLUMN policy_sha256 text CHECK(policy_sha256 ~ '^[0-9a-f]{64}$'),
  ADD COLUMN owner_request_sha256 text CHECK(owner_request_sha256 ~ '^[0-9a-f]{64}$'),
  ADD COLUMN decision_id uuid UNIQUE,
  ADD COLUMN decision_request_sha256 text CHECK(decision_request_sha256 ~ '^[0-9a-f]{64}$'),
  ADD COLUMN decision_reply_sha256 text CHECK(decision_reply_sha256 ~ '^[0-9a-f]{64}$'),
  ADD COLUMN decision_signature text CHECK(decision_signature ~ '^[A-Za-z0-9_-]{86}$'),
  ADD COLUMN decision_signer text CHECK(decision_signer ~ '^[0-9a-f]{64}$'),
  ADD COLUMN decision_expires_ms bigint CHECK(decision_expires_ms>0),
  ADD COLUMN backend_operation uuid UNIQUE,
  ADD COLUMN application_receipt text CHECK(length(application_receipt) BETWEEN 1 AND 256),
  ADD COLUMN application_receipt_id uuid UNIQUE,
  ADD COLUMN application_disposition text CHECK(application_disposition IN ('committed','refused')),
  ADD CONSTRAINT decision_evidence_complete CHECK (
    num_nonnulls(decision_id,decision_request_sha256,decision_reply_sha256,decision_signature,
                 decision_signer,decision_expires_ms) IN (0,6)
    AND (decision_id IS NULL OR (phase <> 'reserved' AND owner_request_sha256 IS NOT NULL
        AND decision_sha256 IS NOT NULL AND decision_sha256=owner_request_sha256))
    AND (owner_request_sha256 IS NULL OR phase='reserved' OR decision_id IS NOT NULL)),
  ADD CONSTRAINT application_evidence_complete CHECK (
    num_nonnulls(application_receipt,application_receipt_id,application_disposition) IN (0,3)
    AND (application_receipt IS NULL OR (phase='observed' AND backend_operation IS NOT NULL))
    AND (backend_operation IS NULL OR phase <> 'observed' OR application_receipt IS NOT NULL));
COMMIT;
