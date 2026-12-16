// host_test.go|management/server/authority/host_test.go|rev 4.1.0
package authority

import (
	"testing"

	"github.com/google/uuid"
)

// Exercise the real projection and publication SQL in a disposable schema.
// The idle fast path must never swallow the last grant's withdrawal or a
// stale browser row just because the live views have become empty.
func TestHostChangeReconciliation(t *testing.T) {
	s, db, exec := upgradedSite(t)
	ctx := t.Context()
	exec(`ALTER TABLE peers ADD ephemeral boolean, ADD ssh_enabled boolean,
 ADD meta_go_os text, ADD meta_flags text;
 CREATE TABLE policies(id text,account_id text,enabled boolean);
 CREATE TABLE group_peers(group_id text,peer_id text,account_id text);
 CREATE TABLE policy_rules(policy_id text,enabled boolean,action text,protocol text,
 authorized_user text,sources text,destinations text,authorized_groups text,
 source_resource text,destination_resource text,session_pub_key text);`)
	exec(hostDDL)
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
