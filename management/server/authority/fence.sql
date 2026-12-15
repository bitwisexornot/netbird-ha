-- fence.sql|management/server/authority/fence.sql|rev 1.0.0
-- The trigger runs in the caller's transaction with invoker permissions.
-- A rapid suspend and restore between sweeps must retire the old grant.
CREATE FUNCTION authority_retire_principal() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $body$
DECLARE
    retired_at bigint := floor(extract(epoch FROM clock_timestamp()))::bigint;
    principal_id text;
BEGIN
    IF TG_TABLE_NAME = 'users' THEN
        principal_id := OLD.id;
        UPDATE authority_bindings
           SET fenced_at = greatest(fenced_at, retired_at), reconciled = false
         WHERE user_id = principal_id;
    ELSE
        principal_id := OLD.user_id;
        NEW.fenced_at := greatest(OLD.fenced_at, retired_at);
        NEW.reconciled := false;
    END IF;

    UPDATE authority_leases
       SET deadline = NULL, revision = revision + 1,
           withdrawn_at = greatest(withdrawn_at, retired_at)
     WHERE user_id = principal_id;
    UPDATE authority_receipts r
       SET outcome = 'withdrawn', resolved_at = clock_timestamp()
      FROM authority_leases l
     WHERE r.peer_key = l.peer_key AND l.user_id = principal_id
       AND r.outcome = 'pending';
    RETURN NEW;
END;
$body$;
