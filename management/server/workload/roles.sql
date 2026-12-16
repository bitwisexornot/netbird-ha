-- roles.sql|management/server/workload/roles.sql|rev 2.1.0
-- psql -X -v ON_ERROR_STOP=1 with distinct, pre-reviewed principal names.
-- Apply per installed family. Do not grant membership or schema ownership.
BEGIN;
GRANT USAGE ON SCHEMA credential_v2 TO :"importer", :"executor", :"custodian", :"reader";
GRANT SELECT ON public.authority_bindings,public.authority_deployment,public.issuer_peer_bindings TO :"importer";
GRANT SELECT(key) ON public.peers TO :"importer";
GRANT INSERT ON public.issuer_peer_bindings, credential_v2.accounts, credential_v2.grants,
 credential_v2.verifiers, credential_v2.outbox TO :"importer";
GRANT EXECUTE ON FUNCTION credential_v2.enrolled TO :"importer", :"executor";
GRANT EXECUTE ON FUNCTION credential_v2.guard TO :"executor";
GRANT SELECT(credential,envelope,executor,valid_until) ON credential_v2.grants TO :"executor";
GRANT SELECT(credential) ON credential_v2.retired TO :"executor";
GRANT SELECT,INSERT,UPDATE ON credential_v2.budget TO :"executor";
GRANT SELECT,INSERT,DELETE,UPDATE(spent) ON credential_v2.challenges TO :"executor";
GRANT SELECT,INSERT,UPDATE(outcome,decision,until_utc) ON credential_v2.operations TO :"executor";
GRANT INSERT ON credential_v2.checks,credential_v2.outbox,credential_v2.receipts TO :"executor";
-- Restricted to an executor's own credential rows by authenticated login.
GRANT SELECT,INSERT,UPDATE(latest,deadline) ON credential_v2.machines TO :"executor";
GRANT SELECT,INSERT ON credential_v2.submissions,credential_v2.dispositions TO :"executor";
GRANT SELECT ON credential_v2.owner_history TO :"reader";
GRANT SELECT ON credential_v2.verifiers TO :"executor";
GRANT SELECT ON credential_v2.inventory,credential_v2.history TO :"reader";
GRANT INSERT(credential,reason) ON credential_v2.retired TO :"custodian";
COMMIT;
