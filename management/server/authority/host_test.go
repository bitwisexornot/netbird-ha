// host_test.go|management/server/authority/host_test.go|rev 4.2.0
package authority

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

func hostFixture(t *testing.T) (*Store, *gorm.DB, func(string, ...any)) {
	t.Helper()
	s, db, exec := upgradedSite(t)
	return s, db, exec
}

// Exercise the real projection and publication SQL in a disposable schema.
// The idle fast path must never swallow the last grant's withdrawal or a
// stale browser row just because the live views have become empty.
func TestHostChangeReconciliation(t *testing.T) {
	s, db, exec := hostFixture(t)
	ctx := t.Context()
	sub := uuid.NewString()
	exec("INSERT INTO users(id,account_id,role) VALUES(?,'account','user')", sub)
	exec(`INSERT INTO authority_bindings(subject,account_id,user_id,previous_issuer,approved_role)
 VALUES(?,'account',?,'old','user')`, sub, sub)
	exec(`INSERT INTO groups VALUES('hosts','account','host-admin','jwt');
 INSERT INTO authority_groups VALUES('account','host-admin','hosts')`)
	sweep := func(wantRevision int, stale bool) {
		t.Helper()
		rows, err := s.HostChanges(ctx)
		if err != nil || (rows["browser"] == "account") != stale {
			t.Fatalf("sweep stale=%t err=%v", stale, err)
		}
		var revision int
		err = db.Statement.ConnPool.QueryRowContext(ctx, `SELECT network_serial FROM accounts WHERE id='account'`).Scan(&revision)
		if err != nil || revision != wantRevision {
			t.Fatalf("expected revision %d, got %d err=%v", wantRevision, revision, err)
		}
	}
	sweep(1, false)
	sweep(1, false)
	stream := s.profile.DashboardStream
	exec(`INSERT INTO issuer_subject VALUES(?,?,1,repeat('d',64),true,true,0,0)`, stream, sub)
	exec(`INSERT INTO issuer_generation VALUES(?,repeat('b',64),?,1,repeat('d',64),
 extract(epoch FROM clock_timestamp())*1000+600000,true,false)`, stream, sub)
	sweep(1, false)
	exec(`INSERT INTO issuer_events VALUES(?,2,repeat('a',64),gen_random_uuid(),gen_random_uuid(),
 'generation','host_granted',?,repeat('b',64),1,extract(epoch FROM clock_timestamp())*1000)`, stream, sub)
	exec(`UPDATE issuer_scope SET issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14000,
 deadline=clock_timestamp()+interval '13 seconds' WHERE stream_id=?`, stream)
	sweep(2, false)
	exec(`INSERT INTO issuer_events VALUES(?,3,repeat('c',64),gen_random_uuid(),gen_random_uuid(),
 'generation','issued',?,repeat('c',64),1,extract(epoch FROM clock_timestamp())*1000)`, stream, sub)
	exec(`INSERT INTO issuer_outbox(stream_id,cursor,digest,operation_id) VALUES(?,3,repeat('c',64),gen_random_uuid())`, stream)
	exec(`UPDATE issuer_scope SET blocked=true,cursor=3,head_cursor=3,digest=repeat('c',64),head_digest=repeat('c',64) WHERE stream_id=?`, stream)
	sweep(2, false)
	var active bool
	if err := db.Statement.ConnPool.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM authority_host_grants)").Scan(&active); err != nil || active {
		t.Fatal("unacknowledged scope granted authorization", err)
	}
	exec(`UPDATE issuer_events SET applied_at=clock_timestamp()-interval '5 seconds' WHERE stream_id=? AND cursor=3`, stream)
	sweep(3, false)
	exec(`UPDATE issuer_scope SET blocked=false,acknowledged=3 WHERE stream_id=?`, stream)
	sweep(4, false)
	exec(`UPDATE issuer_generation SET retired=true WHERE stream_id=?`, stream)
	sweep(5, false)
	sweep(5, false)
	exec(`INSERT INTO peers(id,account_id,user_id,key,ephemeral,meta_go_os)
 VALUES('browser','account',?,'browser-key',true,'js')`, sub)
	exec(`INSERT INTO authority_browser_peers(peer_id,peer_key,account_id,subject,stream_id,
 correlation,target_id,ssh,activated) VALUES('browser','browser-key','account',?,?,
 repeat('b',64),'target',true,true)`, sub, stream)
	sweep(5, true)
}

// Interleave a healthy issuance-only prefix after the host grant publication
// starts but before its browser sweep. Use a PostgreSQL advisory barrier in
// the update so the timing is independent of CPU speed. READ COMMITTED would
// see an empty issuer_live_scope in the final query and reap a valid browser.
func TestHostChangesConcurrentIssuance(t *testing.T) {
	s, db, exec := hostFixture(t)
	readBounded := boundedObservation(t, s, db, exec)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	stream := s.profile.DashboardStream
	sub := uuid.NewString()
	exec("INSERT INTO users(id,account_id,role) VALUES(?,'account','user')", sub)
	exec(`INSERT INTO authority_bindings(subject,account_id,user_id,previous_issuer,approved_role)
 VALUES(?,'account',?,'old','user')`, sub, sub)
	exec(`INSERT INTO groups VALUES('hosts','account','host-admin','jwt');
 INSERT INTO authority_groups VALUES('account','host-admin','hosts')`)
	exec(`INSERT INTO issuer_subject VALUES(?,?,1,repeat('d',64),true,true,0,0)`, stream, sub)
	exec(`INSERT INTO issuer_generation VALUES(?,repeat('b',64),?,1,repeat('d',64),
 extract(epoch FROM clock_timestamp())*1000+600000,true,false)`, stream, sub)
	exec(`INSERT INTO issuer_events VALUES(?,2,repeat('a',64),gen_random_uuid(),gen_random_uuid(),
 'generation','host_granted',?,repeat('b',64),1,extract(epoch FROM clock_timestamp())*1000)`, stream, sub)
	exec(`INSERT INTO peers(id,account_id,user_id,key,ephemeral,ssh_enabled,meta_go_os,meta_flags)
 VALUES('target','account',?,'target-key',false,false,'linux','{"ServerSSHAllowed":true}'),
 ('browser','account',?,'browser-key',true,false,'js','{}')`, sub, sub)
	exec(`INSERT INTO policies VALUES('host','account',true),('temporary','account',true)`)
	exec(`INSERT INTO policy_rules VALUES('host',true,'accept','netbranch-ssh','','["hosts"]','[]',
 '{"hosts":["operator"]}','{}','{"Type":"peer","ID":"target"}','')`)
	exec(`INSERT INTO policy_rules VALUES('temporary',true,'accept','netbranch-ssh',?,'[]','[]','{}',
 '{"Type":"peer","ID":"browser"}','{"Type":"peer","ID":"target"}','')`, sub)
	exec(`INSERT INTO authority_browser_peers(peer_id,peer_key,account_id,subject,stream_id,correlation,target_id,ssh,activated)
 VALUES('browser','browser-key','account',?,?,repeat('b',64),'target',true,true)`, sub, stream)
	exec(`INSERT INTO authority_host_publication VALUES('account',repeat('0',64))`)
	lockID := int64(uuid.New().ID())
	exec(fmt.Sprintf(`CREATE FUNCTION lock_host_publication() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN PERFORM pg_advisory_xact_lock(%d); RETURN NEW; END $$;
 CREATE TRIGGER pause_host_publication BEFORE UPDATE ON authority_host_publication
 FOR EACH ROW EXECUTE FUNCTION lock_host_publication();`, lockID))
	pool, e := db.DB()
	if e != nil {
		t.Fatal(e)
	}
	conn, e := pool.Conn(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	if _, e = conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockID); e != nil {
		t.Fatal(e)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := conn.ExecContext(cleanup, "SELECT pg_advisory_unlock_all()"); err != nil {
			t.Errorf("release publication barrier: %v", err)
		}
	}()
	exec(`UPDATE issuer_scope SET issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '14 seconds' WHERE stream_id=?`, stream)
	var active bool
	if err := conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM authority_current_browser WHERE peer_id='browser')").Scan(&active); err != nil || !active {
		t.Fatalf("browser fixture is not live: %v", err)
	}
	type sweepResult struct {
		stale map[string]string
		err   error
	}
	done := make(chan sweepResult, 1)
	go func() {
		rows, err := s.HostChanges(ctx)
		done <- sweepResult{rows, err}
	}()
	for {
		var blocked bool
		if err := conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE locktype='advisory' AND classid=0 AND objid::bigint=$1 AND NOT granted)`, lockID).Scan(&blocked); err != nil {
			t.Fatal("publication barrier not reached", err)
		}
		if blocked {
			break
		}
		select {
		case result := <-done:
			t.Fatalf("publication completed before barrier: %v", result)
		case <-ctx.Done():
			t.Fatal("publication did not acquire the test barrier")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if e = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`INSERT INTO issuer_events VALUES(?,3,repeat('c',64),gen_random_uuid(),gen_random_uuid(),
 'generation','issued',?,repeat('c',64),1,extract(epoch FROM clock_timestamp())*1000)`, stream, sub).Error; err != nil {
			return err
		}
		if err := tx.Exec(`INSERT INTO issuer_outbox(stream_id,cursor,digest,operation_id) VALUES(?,3,repeat('c',64),gen_random_uuid())`, stream).Error; err != nil {
			return err
		}
		return tx.Exec(`UPDATE issuer_scope SET blocked=true,cursor=3,head_cursor=3,digest=repeat('c',64),head_digest=repeat('c',64) WHERE stream_id=?`, stream).Error
	}); e != nil {
		t.Fatal(e)
	}
	if _, e = conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", lockID); e != nil {
		t.Fatal(e)
	}
	select {
	case result := <-done:
		if result.err != nil || len(result.stale) != 0 {
			t.Fatalf("concurrent issuance disturbed valid browser: %v", result)
		}
	case <-ctx.Done():
		t.Fatal("publication did not finish")
	}
	exec(`UPDATE issuer_scope SET blocked=false,acknowledged=3 WHERE stream_id=?`, stream)
	if err := conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM authority_current_browser WHERE peer_id='browser')").Scan(&active); err != nil || !active {
		t.Fatal("browser disappeared after benign publication", err)
	}
	// Observe a fresh independent checkpoint after the interleaving
	// regression, without changing the generation or any prior grant.
	exec(`UPDATE issuer_scope SET
 issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '13 seconds' WHERE stream_id=?`, stream)
	ruleCtx, cancelRules := context.WithTimeout(ctx, 1500*time.Millisecond)
	rules, ruleErr := s.HostRules(ruleCtx, "target-key")
	cancelRules()
	if ruleErr != nil || len(rules) != 1 || rules[0].Protocol != "netbranch-ssh" || rules[0].Subject != sub || len(rules[0].Users) != 1 || rules[0].Users[0] != "operator" {
		t.Fatalf("bounded target host rules changed or unavailable: %v", ruleErr)
	}
	ruleCtx, cancelRules = context.WithTimeout(ctx, 1500*time.Millisecond)
	rules, ruleErr = s.HostRules(ruleCtx, "unknown-target")
	cancelRules()
	if ruleErr != nil || len(rules) != 0 {
		t.Fatalf("unknown target host rules: %v", ruleErr)
	}
	observed, err := readBounded("browser-key", "", "")
	if err != nil || !observed.policy.After(time.Now()) || !observed.deadline.After(time.Now()) {
		t.Fatalf("bounded runtime role refused known browser lease: %v", err)
	}
	bounded, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
	end, err := s.Lease(bounded, "browser-key")
	stop()
	if err != nil || !end.Equal(observed.deadline) {
		t.Fatalf("pooled browser read changed or refused current lease: %v", err)
	}
	exec(`UPDATE issuer_scope SET blocked=true WHERE stream_id=?`, stream)
	if end, err := s.Lease(ctx, "browser-key"); !errors.Is(err, ErrUnavailable) || !end.IsZero() {
		t.Fatalf("browser unavailable misclassified: %v", err)
	}
	exec(`UPDATE policy_rules SET enabled=false WHERE policy_id='host'`)
	if _, err := s.Lease(ctx, "browser-key"); !errors.Is(err, ErrDenied) {
		t.Fatalf("withdrawn host policy was not terminal: %v", err)
	}
	exec(`UPDATE policy_rules SET enabled=true WHERE policy_id='host'`)
	exec(`UPDATE issuer_scope SET blocked=false WHERE stream_id=?`, stream)
	exec(`UPDATE issuer_generation SET retired=true WHERE stream_id=?`, stream)
	if observed, err := readBounded("browser-key", "", ""); !errors.Is(err, ErrDenied) || !observed.deadline.IsZero() {
		t.Fatalf("bounded runtime role retired browser: %v", err)
	}
	if rows, e := s.HostChanges(ctx); e != nil || rows["browser"] != "account" {
		t.Fatal("terminal generation didn't reap browser", e)
	}
}
