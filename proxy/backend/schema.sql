-- schema.sql|proxy/backend/schema.sql|rev 2.1.0
-- Install on the application writer only. Keep schema ownership separate
-- from the runtime, with only SELECT and INSERT on the receipt table.
CREATE SCHEMA nb_application;
REVOKE ALL ON SCHEMA nb_application FROM PUBLIC;
CREATE TABLE nb_application.outcomes(
    operation uuid PRIMARY KEY,
    deployment uuid NOT NULL,
    resource uuid NOT NULL,
    management_operation uuid NOT NULL,
    intent text NOT NULL CHECK(intent ~ '^[0-9a-f]{64}$'),
    caller text NOT NULL CHECK(caller ~ '^[0-9a-f]{64}$'),
    receipt_id uuid NOT NULL UNIQUE,
    receipt text NOT NULL CHECK(length(receipt) BETWEEN 1 AND 256),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (deployment,resource,management_operation)
);
REVOKE ALL ON nb_application.outcomes FROM PUBLIC;
