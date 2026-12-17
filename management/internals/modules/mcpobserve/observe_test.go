// observe_test.go|management/internals/modules/mcpobserve/observe_test.go|rev 4.2.0
package mcpobserve

import (
	"context"
	"database/sql"
	"flag"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/internal/readplan"
	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	_ "github.com/jackc/pgx/v5/stdlib"
	"gorm.io/gorm"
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
 SET LOCAL join_collapse_limit=6;
 SET LOCAL from_collapse_limit=7;
 CREATE TEMP TABLE authority_leases(peer_key text,subject text,account_id text,user_id text,issuer_stream_id text);
 INSERT INTO authority_leases VALUES('a','s','acct','u','cli'),('b','other','acct','v','cli'),('c','s','else','u','else');
 CREATE TEMP TABLE authority_bindings AS SELECT subject,user_id,account_id,false disabled,false conflicted FROM authority_leases;
 CREATE TEMP TABLE authority_receipts AS SELECT peer_key,subject,'pending'::text outcome FROM authority_leases;
 CREATE TEMP TABLE live_rows AS SELECT peer_key,account_id,now()+interval '1 minute' policy_deadline FROM authority_leases;
 CREATE TEMP VIEW authority_live_peers AS SELECT * FROM live_rows
 WHERE current_setting('join_collapse_limit')='1' AND current_setting('from_collapse_limit')='1';
 CREATE TEMP TABLE issuer_scope AS SELECT floor(extract(epoch FROM now())*1000)::bigint issued_ms,
 floor(extract(epoch FROM now())*1000)::bigint+12000 expires_ms, now()+interval '12 seconds' deadline,8::bigint acknowledged,10::bigint head_cursor,'cli'::text stream_id,
 'id'::text issuer,'org'::text org_id,'dep'::text deployment_id,'netbranch-cli'::text audience,2::bigint epoch,
 false fault,now() last_ack;
 CREATE TEMP VIEW issuer_live_scope AS SELECT * FROM issuer_scope
 WHERE NOT fault AND deadline>clock_timestamp() AND expires_ms>extract(epoch FROM clock_timestamp())*1000;`)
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
	checkScope := func(n int64) {
		t.Helper()
		for _, signedFirst := range []bool{false, true} {
			deadline := time.Now().Unix() + 2
			end, signed := deadline, deadline+8
			if signedFirst {
				end, signed = signed, end
			}
			if _, err := tx.ExecContext(ctx, "UPDATE issuer_scope SET deadline=to_timestamp($1),expires_ms=$2", float64(end), signed*1000+999); err != nil {
				t.Fatal(err)
			}
			data, at, until := Read(ctx, tx, p, d, "get_peer_lease_status")
			if data["active"] != n || at <= 1 || until != deadline {
				t.Fatalf("lease count %d must expire at %d, observed %d..%d", n, deadline, at, until)
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE issuer_scope SET deadline=now()+interval '12 seconds',expires_ms=issued_ms+12000"); err != nil {
			t.Fatal(err)
		}
	}
	checkScope(1)
	checkCaller := func() {
		t.Helper()
		var restored bool
		if err := tx.QueryRowContext(ctx, `SELECT current_setting('join_collapse_limit')='6'
 AND current_setting('from_collapse_limit')='7'`).Scan(&restored); err != nil || !restored {
			t.Fatalf("caller transaction not restored: %v", err)
		}
	}
	checkCaller()
	if data, _, _ := Read(ctx, struct{ Reader }{tx}, p, d, "get_peer_lease_status"); data != nil {
		t.Fatal("query-only pool used without a transaction")
	}
	if _, e = tx.ExecContext(ctx, "ALTER VIEW authority_live_peers RENAME COLUMN policy_deadline TO hidden"); e != nil {
		t.Fatal(e)
	}
	if data, _, _ := Read(ctx, tx, p, d, "get_peer_lease_status"); data != nil {
		t.Fatal("failed query released values")
	}
	checkCaller()
	if _, e = tx.ExecContext(ctx, "ALTER VIEW authority_live_peers RENAME COLUMN hidden TO policy_deadline"); e != nil {
		t.Fatal(e)
	}
	verify("get_peer_lease_status", "active", 1)
	if _, e = tx.ExecContext(ctx, "DELETE FROM live_rows WHERE peer_key='a'"); e != nil {
		t.Fatal(e)
	}
	verify("get_peer_lease_status", "active", 0)
	verify("get_peer_lease_status", "expiresAt", 0)
	checkScope(0)
	verify("get_pending_operations", "pending", 1)
	verify("get_issuer_sync_status", "ack", 8)
	verify("get_withdrawal_status", "pending", 2)
	if _, e = tx.ExecContext(ctx, "UPDATE issuer_scope SET expires_ms=issued_ms"); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"get_peer_lease_status", "get_issuer_sync_status", "get_withdrawal_status"} {
		if data, at, _ := Read(ctx, tx, p, d, name); data != nil || at == 0 {
			t.Fatal("expired scope turned into a measurement", name)
		}
	}
	if _, e = tx.ExecContext(ctx, "UPDATE issuer_scope SET issued_ms=issued_ms-16000"); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, "UPDATE authority_bindings SET conflicted=true WHERE subject='s'"); e != nil {
		t.Fatal(e)
	}
	if data, at, _ := Read(ctx, tx, p, d, "get_pending_operations"); data != nil || at == 0 {
		t.Fatal("pending count for a conflicted binding")
	}
	p.Subject = "unknown"
	for _, name := range []string{"get_issuer_sync_status", "get_withdrawal_status", "get_peer_lease_status", "get_database_replication_status", "get_pending_operations"} {
		if data, at, _ := Read(ctx, tx, p, d, name); data != nil || at == 0 {
			t.Fatal("missing observation exposed", name)
		}
	}
	if _, e = tx.ExecContext(ctx, "SELECT 1"); e != nil {
		t.Fatal(e)
	}
	t.Run("read-only planner scope", func(t *testing.T) { checkReadPlan(t, ctx, db) })
}

// Use a dedicated session so both an accidental switch of connections and
// a planner setting left on the pooled session are detectable.
func checkReadPlan(t *testing.T, ctx context.Context, db *sql.DB) {
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const stateSQL = `SELECT pg_backend_pid(), current_setting('join_collapse_limit'),
                             current_setting('from_collapse_limit'), current_setting('transaction_read_only')`
	type state struct {
		pid                  int
		join, from, readOnly string
	}
	capture := func(db Reader) state {
		t.Helper()
		var s state
		if err := db.QueryRowContext(ctx, stateSQL).Scan(&s.pid, &s.join, &s.from, &s.readOnly); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := capture(conn)
	for _, interrupt := range []bool{false, true} {
		ran := false
		err := readplan.Do(ctx, conn, func(tx gorm.ConnPool) error {
			ran = true
			if got := capture(tx); got != (state{before.pid, "1", "1", "on"}) {
				t.Fatalf("wrong planner context: %+v", got)
			}
			if interrupt {
				return sql.ErrNoRows
			}
			return nil
		})
		if !ran || interrupt && err != sql.ErrNoRows || !interrupt && err != nil || capture(conn) != before {
			t.Fatalf("session after planner read, interrupted=%t: %v", interrupt, err)
		}
	}
	// Force a running query past the 500 ms deadline. A late empty tenant
	// would be indistinguishable from a current zero without this guard.
	_, err = conn.ExecContext(ctx, `SET search_path=pg_temp,pg_catalog;
      CREATE TEMP TABLE authority_leases AS SELECT 'key'::text peer_key,'s'::text subject,
        'acct'::text account_id,'u'::text user_id,'cli'::text issuer_stream_id;
      CREATE TEMP TABLE authority_bindings AS SELECT subject,account_id,user_id,false conflicted,
        false disabled FROM authority_leases;
      CREATE TEMP TABLE issuer_live_scope AS SELECT 'cli'::text stream_id,'netbranch-cli'::text audience,
        now()+interval '10 seconds' deadline,floor(extract(epoch FROM now())*1000)::bigint+10000 expires_ms;
      CREATE TEMP VIEW authority_live_peers AS SELECT peer_key,account_id,now()+interval '1 minute' policy_deadline
        FROM authority_leases CROSS JOIN pg_sleep(3);`)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	data, at, expiry := Read(ctx, conn, &mcptrust.Proof{Subject: "s", AccountID: "acct", UserID: "u"}, deployment.Profile{CLIStream: "cli"}, "get_peer_lease_status")
	if elapsed := time.Since(start); data != nil || at != 1 || expiry != 0 || elapsed < 400*time.Millisecond || elapsed >= 2*time.Second {
		t.Fatalf("stalled SQL must be cancelled without a projection, elapsed=%s", elapsed)
	}
}
