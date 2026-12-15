-- access_upgrade.sql|management/tools/issuer-sync/access_upgrade.sql|rev 2.1.0
-- Apply once to existing capability roles after reader_upgrade.sql.
GRANT SELECT,INSERT ON issuer_sponsors TO nbha_stream_init;
GRANT SELECT ON issuer_sponsors TO nbha_stream_reader;
GRANT UPDATE(resolve_after,resolve_attempts) ON issuer_subject TO nbha_stream_reader;
GRANT SELECT,INSERT,UPDATE ON issuer_disclosure TO nbha_stream_reader;
GRANT SELECT ON issuer_live_sponsor TO nbha_stream_check;
