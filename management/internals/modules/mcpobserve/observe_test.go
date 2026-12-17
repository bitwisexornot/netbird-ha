// observe_test.go|management/internals/modules/mcpobserve/observe_test.go|rev 4.2.0
package mcpobserve

import (
	"context"
	"database/sql"
	"flag"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	_ "github.com/jackc/pgx/v5/stdlib"
)

var guest = flag.Bool("local-peer-fixture", false, "Use PostgreSQL peer authentication in a disposable guest")

func TestAuthorizedProjections(t *testing.T) {
	if !*guest {
		t.Skip("requires isolated PostgreSQL guest")
	}
	db, e := sql.Open("pgx", "host=/run/postgresql dbname=postgres sslmode=disable")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = tx.Rollback() }()
	_, e = tx.ExecContext(ctx, `SET LOCAL search_path=pg_temp,pg_catalog;
 CREATE TEMP TABLE authority_leases(peer_key text,subject text,account_id text,user_id text,issuer_stream_id text);
 INSERT INTO authority_leases VALUES('a','s','acct','u','cli'),('b','other','acct','v','cli'),('c','s','else','u','else');
 CREATE TEMP TABLE authority_bindings AS SELECT subject,user_id,account_id,false disabled,false conflicted FROM authority_leases;
 CREATE TEMP TABLE authority_receipts AS SELECT peer_key,subject,'pending'::text outcome FROM authority_leases;
 CREATE TEMP TABLE authority_live_peers AS SELECT peer_key,account_id,now()+interval '1 minute' policy_deadline FROM authority_leases;
 CREATE TEMP TABLE issuer_scope AS SELECT floor(extract(epoch FROM now())*1000)::bigint issued_ms,
 now()+interval '12 seconds' deadline,8::bigint acknowledged,10::bigint head_cursor,'cli'::text stream_id,
 'id'::text issuer,'org'::text org_id,'dep'::text deployment_id,'netbranch-cli'::text audience,2::bigint epoch,
 false fault,now() last_ack;`)
	if e != nil {
		t.Fatal(e)
	}
	p := &mcptrust.Proof{UserID: "u", AccountID: "acct", Subject: "s"}
	d := deployment.Profile{Issuer: "id", DeploymentID: "dep", OrganizationID: "org", CLIStream: "cli", MinimumEpoch: 1}
	verify := func(name, key string, val int64) {
		t.Helper()
		data, at, until := Read(ctx, tx, p, d, name)
		if data[key] != val || at <= 1 || until <= at || until > at+3 {
			t.Fatalf("%s withheld or wrong scope", name)
		}
	}
	verify("get_peer_lease_status", "active", 1)
	if _, e = tx.ExecContext(ctx, "DELETE FROM authority_live_peers WHERE peer_key='a'"); e != nil {
		t.Fatal(e)
	}
	verify("get_peer_lease_status", "active", 0)
	verify("get_peer_lease_status", "expiresAt", 0)
	verify("get_pending_operations", "pending", 1)
	verify("get_issuer_sync_status", "ack", 8)
	verify("get_withdrawal_status", "pending", 2)
	if _, e = tx.ExecContext(ctx, "UPDATE issuer_scope SET issued_ms=issued_ms-16000"); e != nil {
		t.Fatal(e)
	}
	p.Subject = "unknown"
	for _, name := range []string{"get_issuer_sync_status", "get_withdrawal_status", "get_peer_lease_status", "get_database_replication_status"} {
		if data, at, _ := Read(ctx, tx, p, d, name); data != nil || at == 0 {
			t.Fatal("missing observation exposed", name)
		}
	}
	if _, e = tx.ExecContext(ctx, "SELECT 1"); e != nil {
		t.Fatal(e)
	}
}
