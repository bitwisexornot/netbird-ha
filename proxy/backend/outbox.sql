-- outbox.sql|proxy/backend/outbox.sql|rev 4.0.0
-- Application writer migration. Install after schema.sql while writers are fenced.
CREATE TABLE nb_application.outbox (
    operation uuid PRIMARY KEY REFERENCES nb_application.outcomes(operation)
        DEFERRABLE INITIALLY DEFERRED,
    destination uuid NOT NULL,
    verifier text NOT NULL CHECK(verifier ~ '^[0-9a-f]{64}$'),
    command bytea NOT NULL CHECK(octet_length(command) BETWEEN 1 AND 32768),
    expires_ms bigint NOT NULL CHECK(expires_ms > 0),
    commitment text NOT NULL UNIQUE CHECK(commitment ~ '^[0-9a-f]{64}$')
);
CREATE TABLE nb_application.dispatches (
    operation uuid PRIMARY KEY REFERENCES nb_application.outbox(operation),
    admitted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE nb_application.confirmations (
    operation uuid PRIMARY KEY REFERENCES nb_application.dispatches(operation),
    disposition text NOT NULL CHECK(disposition IN ('applied','refused')),
    signature bytea NOT NULL CHECK(octet_length(signature)=64),
    confirmed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON nb_application.outbox, nb_application.dispatches, nb_application.confirmations FROM PUBLIC;
