-- resource_recovery.sql|management/server/resourcegate/resource_recovery.sql|rev 4.0.0
-- Apply once after resource_evidence.sql with the Management writers fenced.
-- Never invent historical clocks or signatures for preexisting operations.
BEGIN;
ALTER TABLE resource_dispatch
  ADD COLUMN management_issued_ms bigint,
  ADD COLUMN management_signature bytea,
  ADD COLUMN phase_until_ms bigint,
  ADD CONSTRAINT reservation_evidence_complete CHECK (
    num_nonnulls(management_issued_ms,management_signature,phase_until_ms) IN (0,3)
    AND (management_signature IS NULL OR (
         octet_length(management_signature)=64
         AND encode(sha256(management_signature),'hex')=proof_sha256
         AND management_issued_ms>0 AND management_issued_ms<phase_until_ms
         AND phase_until_ms<=expires_ms AND (phase<>'reserved' OR phase_until_ms=expires_ms)
         AND expires_ms-management_issued_ms<=5000)));
COMMIT;
