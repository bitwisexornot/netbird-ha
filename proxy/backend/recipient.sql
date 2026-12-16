-- recipient.sql|proxy/backend/recipient.sql|rev 4.0.0
-- Separate recipient writer migration. No sender or proxy access.
CREATE SCHEMA nb_recipient;
REVOKE ALL ON SCHEMA nb_recipient FROM PUBLIC;
CREATE TABLE nb_recipient.deliveries (
    operation uuid PRIMARY KEY,
    destination uuid NOT NULL,
    sender_leaf text NOT NULL CHECK(sender_leaf ~ '^[0-9a-f]{64}$'),
    sender_key text NOT NULL CHECK(sender_key ~ '^[0-9a-f]{64}$'),
    commitment text NOT NULL UNIQUE CHECK(commitment ~ '^[0-9a-f]{64}$'),
    disposition text NOT NULL CHECK(disposition IN ('applied','refused')),
    signature bytea NOT NULL CHECK(octet_length(signature)=64),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON nb_recipient.deliveries FROM PUBLIC;
