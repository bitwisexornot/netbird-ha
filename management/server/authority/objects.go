// objects.go|management/server/authority/objects.go|rev 2.1.0
package authority

import (
	"context"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate"
	"github.com/bitwisexornot/netbranch/management/server/workload"
	"strings"
)

func bodyOf(name string) string {
	_, rest, ok := strings.Cut(deploymentDDL, "CREATE FUNCTION "+name+"()")
	if !ok {
		return ""
	}
	_, rest, ok = strings.Cut(rest, "AS $fn$")
	if !ok {
		return ""
	}
	body, _, ok := strings.Cut(rest, "$fn$;")
	if !ok {
		return ""
	}
	return body
}

// Verify the actual trigger bindings and stored procedure definitions in the
// same trusted authority schema. A same-named object is insufficient.
func verifyObjects(ctx context.Context, db issuerstate.Queryer, credentials bool) bool {
	var ok bool
	err := db.QueryRowContext(ctx, `WITH a AS (
 SELECT c.relowner AS owner,c.relnamespace AS ns,n.nspname AS n
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE c.oid='authority_site'::regclass AND c.relkind='r'
 ), expected(rel,trig,kind,fn,body) AS (VALUES
 ('authority_receipts','authority_receipt_audit',21,'authority_log_receipt',$1::text),
 ('authority_audit','authority_audit_immutable',27,'authority_immutable_row',$2),
 ('authority_tombstones','authority_tombstone_immutable',27,'authority_immutable_row',$2),
 ('authority_maintenance','authority_maintenance_immutable',27,'authority_immutable_row',$2),
 ('authority_bindings','authority_prevent_reuse',23,'authority_prevent_reuse',$3::text))
 SELECT
 current_setting('session_replication_role')='origin' AND NOT pg_is_in_recovery()
 AND current_setting('transaction_read_only')='off'
 AND NOT EXISTS (SELECT FROM pg_namespace n,LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) acl
    WHERE n.nspname=ANY(current_schemas(false)) AND acl.grantee=0 AND acl.privilege_type='CREATE')
 AND NOT EXISTS(SELECT FROM unnest(ARRAY['authority_deployment','authority_receipts','authority_audit','authority_maintenance',
    'authority_bindings','authority_tombstones','authority_audit_cursor','authority_audit_receipt',
    'issuer_scope','issuer_sponsors','issuer_disclosure','issuer_events','issuer_generation','issuer_subject']) r(rel)
    WHERE NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=to_regclass(r.rel) AND c.relnamespace=a.ns
     AND c.relkind='r' AND c.relowner=a.owner AND NOT EXISTS(SELECT FROM aclexplode(c.relacl) acl
      WHERE acl.grantee=0 AND acl.privilege_type IN ('UPDATE','INSERT','DELETE','TRUNCATE'))))
 AND (SELECT count(*)=5 FROM expected e JOIN pg_trigger t ON t.tgrelid=to_regclass(e.rel)
     AND t.tgname=e.trig AND t.tgenabled IN ('O','A') AND t.tgtype=e.kind AND t.tgqual IS NULL
    JOIN pg_proc p ON p.oid=t.tgfoid AND p.proname=e.fn AND p.prosrc=e.body
    WHERE p.pronamespace=a.ns AND p.proowner=a.owner AND p.prosecdef=(e.fn='authority_log_receipt')
    AND (NOT p.prosecdef OR p.proconfig=ARRAY[format('search_path=pg_catalog, %I, pg_temp',a.n)]))
 AND EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('authority_audit_number()')
   AND p.pronamespace=a.ns AND p.proowner=a.owner AND p.prosrc=$4 AND NOT p.prosecdef
   AND p.proconfig=ARRAY[format('search_path=pg_catalog, %I, pg_temp',a.n)])
 FROM a`, bodyOf("authority_log_receipt"), bodyOf("authority_immutable_row"), bodyOf("authority_prevent_reuse"), bodyOf("authority_audit_number")).Scan(&ok)
	return err == nil && ok && (!credentials || workload.VerifySchema(ctx, db))
}
