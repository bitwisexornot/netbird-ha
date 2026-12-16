-- writer_isolation_test.sql|management/tools/issuer-sync/writer_isolation_test.sql|rev 2.1.0
-- Disposable empty Management test database, after both access scripts.
-- Roll back all fixtures. Run only on a fresh isolated guest as the owner.
BEGIN;
CREATE ROLE reader_fixture_a LOGIN;
CREATE ROLE reader_fixture_b LOGIN;
CREATE ROLE init_fixture_a LOGIN;
GRANT netbranch_stream_reader TO reader_fixture_a,reader_fixture_b;
GRANT netbranch_stream_init TO init_fixture_a;
INSERT INTO public.issuer_principals(principal,principal_oid,duty,stream_id)
 SELECT rolname,oid,CASE WHEN rolname='init_fixture_a' THEN 'init' ELSE 'reader' END,
 CASE WHEN rolname='reader_fixture_b' THEN 'a46e2718-ab59-49e3-83bf-5462bd657803' ELSE 'a46e2718-ab59-49e3-83bf-5462bd657802' END::uuid
 FROM pg_roles WHERE rolname IN ('reader_fixture_a','reader_fixture_b','init_fixture_a');
SET SESSION AUTHORIZATION init_fixture_a;
INSERT INTO public.issuer_scope(stream_id,deployment_id,org_id,issuer,audience,epoch)
 VALUES('a46e2718-ab59-49e3-83bf-5462bd657802',gen_random_uuid(),gen_random_uuid(),'https://test.example','netbranch-cli',1);
INSERT INTO public.issuer_sponsors(stream_id,credential,subject,policy_sha256,credential_revision)
 SELECT stream_id,'e6397f20-dd7f-4a85-8bf6-12400a554810',gen_random_uuid(),repeat('b',64),1 FROM public.issuer_scope;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION reader_fixture_a;
DO $case$
BEGIN
 UPDATE public.issuer_scope SET blocked=true WHERE audience='netbranch-cli';
 IF NOT FOUND THEN RAISE EXCEPTION 'reader denied own scope'; END IF;
 BEGIN
  UPDATE public.issuer_scope SET cursor=1,head_cursor=1 WHERE audience='netbranch-cli';
  RAISE EXCEPTION 'published without evidence';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
 BEGIN
  INSERT INTO public.issuer_disclosure VALUES('e6397f20-dd7f-4a85-8bf6-12400a554810',1,0,0,'',1,repeat('a',64),
    1,clock_timestamp(),false,true,0,'[]',repeat('a',64),repeat('b',64));
  RAISE EXCEPTION 'disclosure lacked evidence';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
 INSERT INTO public.issuer_fence(stream_id,scope,target,reason)
 SELECT stream_id,'application','test','scope_suspended' FROM public.issuer_scope;
END$case$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION reader_fixture_b;
DO $case$
BEGIN
 IF EXISTS (SELECT FROM public.issuer_scope) OR EXISTS (SELECT FROM public.issuer_fence)
  THEN RAISE EXCEPTION 'cross-scope read'; END IF;
 UPDATE public.issuer_scope SET blocked=false;
 IF FOUND THEN RAISE EXCEPTION 'cross-scope update'; END IF;
 BEGIN
  INSERT INTO public.issuer_fence(stream_id,scope,target,reason)
  VALUES('a46e2718-ab59-49e3-83bf-5462bd657802','application','test','organization_disabled');
  RAISE EXCEPTION 'cross-scope insert';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
  UPDATE public.accounts SET network_serial=network_serial+1;
  RAISE EXCEPTION 'unauthorized serial advance';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
END$case$;
RESET SESSION AUTHORIZATION;
DO $case$
BEGIN
 IF (SELECT count(*) FROM public.issuer_transitions WHERE principal='init_fixture_a')<>1
  THEN RAISE EXCEPTION 'missing transition history'; END IF;
END$case$;
ROLLBACK;
