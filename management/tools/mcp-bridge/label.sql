-- label.sql|management/tools/mcp-bridge/label.sql|rev 3.0.0
-- Install once as a separate offline owner. The installer enrolls exactly one
-- target for each approved local login. Grant this login only schema USAGE
-- and EXECUTE on the two named functions. Keep it outside Management roles.
BEGIN;
CREATE SCHEMA mcp_review;
REVOKE ALL ON SCHEMA mcp_review FROM PUBLIC;
CREATE TABLE mcp_review.labels(
 profile text NOT NULL CHECK (profile ~ '^[0-9a-f]{64}$'),
 target text NOT NULL CHECK (target ~ '^[A-Za-z0-9_.:-]{1,128}$'),
 label text NOT NULL CHECK (label ~ '^[A-Za-z0-9_.:-]{1,128}$'),
 revision bigint NOT NULL CHECK(revision>0),PRIMARY KEY(profile,target)
);
CREATE TABLE mcp_review.enrollment(
 actor regrole PRIMARY KEY,profile text NOT NULL,target text NOT NULL,
 FOREIGN KEY(profile,target) REFERENCES mcp_review.labels);
CREATE TABLE mcp_review.receipts(
 operation uuid PRIMARY KEY,profile text NOT NULL,target text NOT NULL,
 claim text UNIQUE NOT NULL, commitment text UNIQUE NOT NULL, receipt text NOT NULL,
 before_value text NOT NULL, after_value text NOT NULL, revision bigint NOT NULL,
 committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),UNIQUE(profile,target,revision),
 FOREIGN KEY(profile,target) REFERENCES mcp_review.labels);
CREATE FUNCTION mcp_review.lookup(p text,t text,o uuid,h text,d text)
RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT r.receipt FROM mcp_review.receipts r JOIN mcp_review.enrollment e USING(profile,target)
 WHERE e.actor=session_user::regrole AND r.profile=p AND r.target=t AND r.operation=o AND r.claim=h AND r.commitment=d
$$;
CREATE FUNCTION mcp_review.apply(p text,t text,o uuid,h text,d text,old_label text,new_label text,rev bigint,deadline bigint,evidence text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM 1 FROM mcp_review.enrollment WHERE actor=session_user::regrole AND profile=p AND target=t FOR SHARE;
 IF NOT FOUND OR old_label=new_label OR length(evidence)>8192 OR h !~ '^[0-9a-f]{64}$' OR d !~ '^[0-9a-f]{64}$' THEN
  RAISE EXCEPTION 'unapproved operation'; END IF;
 UPDATE mcp_review.labels SET label=new_label,revision=revision+1 WHERE profile=p AND target=t AND label=old_label AND revision=rev;
 IF NOT FOUND THEN RAISE EXCEPTION 'stale target'; END IF;
 INSERT INTO mcp_review.receipts(operation,profile,target,claim,commitment,receipt,before_value,after_value,revision)
 VALUES(o,p,t,h,d,evidence,old_label,new_label,rev+1);
 IF deadline IS NULL OR extract(epoch FROM clock_timestamp())*1000 >= deadline THEN RAISE EXCEPTION 'expired'; END IF;
 RETURN true;
END $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mcp_review FROM PUBLIC;
COMMIT;
