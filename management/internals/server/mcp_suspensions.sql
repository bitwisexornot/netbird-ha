-- mcp_suspensions.sql|management/internals/server/mcp_suspensions.sql|rev 3.0.0
-- Run once as the independent migration owner in the Management authority DB.
-- Grant SELECT, INSERT on public.mcp_suspensions to the service login only.
BEGIN;
CREATE TABLE public.mcp_suspensions (
    account_id text PRIMARY KEY CHECK (length(account_id) BETWEEN 1 AND 128),
    actor text NOT NULL CHECK (length(actor) BETWEEN 1 AND 128),
    profile_sha256 text NOT NULL CHECK (profile_sha256 ~ '^[a-f0-9]{64}$'),
    operation uuid NOT NULL UNIQUE,
    suspended_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON public.mcp_suspensions FROM PUBLIC;
COMMIT;
