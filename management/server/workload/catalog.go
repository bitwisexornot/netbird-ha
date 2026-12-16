// catalog.go|management/server/workload/catalog.go|rev 2.1.0
package workload

import (
	"context"
	_ "embed"
	"strings"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate"
)

//go:embed schema.sql
var schemaDDL string

func expectedProcedure(ddl, name string) string {
	_, suffix, ok := strings.Cut(ddl, "FUNCTION credential_v2."+name+"(")
	if !ok {
		return ""
	}
	_, suffix, ok = strings.Cut(suffix, "AS $$")
	if !ok {
		return ""
	}
	body, _, ok := strings.Cut(suffix, "$$;")
	if !ok {
		return ""
	}
	return body
}

// VerifySchema checks the installed protections for enabled credentials.
// Trigger names alone cannot establish whether they still prevent admission.
func VerifySchema(ctx context.Context, db issuerstate.Queryer) bool {
	var ready bool
	err := db.QueryRowContext(ctx, `WITH anchor AS (
   SELECT n.oid,n.nspowner FROM pg_catalog.pg_namespace n WHERE n.nspname='credential_v2'
    AND n.nspowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.authority_site'::regclass)
 ), expected(tab,trig,kind,fn,body) AS (VALUES
   ('credential_v2.checks','record_check',7,'record_check',$9::text),
   ('public.peers','preserve_peer_class',23,'claim_peer',$1::text),
   ('credential_v2.grants','preserve_peer_class',7,'claim_peer',$1),
   ('credential_v2.grants','record_reviews',5,'review',$2::text),
   ('credential_v2.grants','credential_sponsor',5,'check_sponsor',$3::text),
   ('credential_v2.retired','lock_retirement',7,'lock_retirement',$4::text),
   ('credential_v2.retired','terminal',5,'terminal',$5::text),
   ('public.issuer_fence','credential_retirement',5,'fence',$6::text)
 ), actual AS (
  SELECT p.* FROM pg_catalog.pg_proc p JOIN anchor n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
   WHERE p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.prokind='f'
    AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl WHERE acl.grantee=0)
 )
 SELECT (SELECT count(*)=8 FROM expected e JOIN pg_catalog.pg_trigger t ON t.tgrelid=to_regclass(e.tab)
   AND t.tgname=e.trig AND t.tgenabled IN ('O','A') AND t.tgtype=e.kind AND t.tgqual IS NULL
   JOIN actual p ON p.oid=t.tgfoid AND p.proname=e.fn AND p.prosrc=e.body
   WHERE e.tab<>'public.peers' OR t.tgattr::text=(SELECT attnum::text FROM pg_attribute
    WHERE attrelid=t.tgrelid AND attname='key' AND NOT attisdropped))
 AND EXISTS(SELECT FROM actual p WHERE p.proname='guard' AND p.prosrc=$7)
 AND EXISTS(SELECT FROM actual p WHERE p.proname='enrolled' AND p.prosrc=$8)
 AND (SELECT count(*)=11 FROM pg_catalog.pg_class c WHERE c.relnamespace=n.oid AND c.relowner=n.nspowner
   AND c.relkind='r' AND c.relrowsecurity AND c.relname IN
   ('grants','operations','retired','verifiers','challenges','receipts','machines','outbox','submissions','dispositions','checks'))
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_class c,LATERAL aclexplode(c.relacl) acl
   WHERE c.relnamespace=n.oid AND acl.grantee=0)
 AND NOT EXISTS(SELECT FROM pg_constraint c WHERE c.connamespace=n.oid AND NOT c.convalidated)
 FROM anchor n`, expectedProcedure(schemaDDL, "claim_peer"), expectedProcedure(schemaDDL, "review"),
		expectedProcedure(schemaDDL, "check_sponsor"), expectedProcedure(schemaDDL, "lock_retirement"),
		expectedProcedure(schemaDDL, "terminal"), expectedProcedure(schemaDDL, "fence"), expectedProcedure(schemaDDL, "guard"),
		expectedProcedure(schemaDDL, "enrolled"), expectedProcedure(schemaDDL, "record_check")).Scan(&ready)
	return err == nil && ready
}
