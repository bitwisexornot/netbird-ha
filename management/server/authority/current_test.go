// current_test.go|management/server/authority/current_test.go|rev 4.0.0

package authority

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func upgradedSite(t *testing.T) (*Store, *gorm.DB, func(string, ...any)) {
	t.Helper()
	s, db := fixture(t)
	ctx := t.Context()
	p := deployment.Profile{Version: 2, DeploymentID: uuid.NewString(), OrganizationID: uuid.NewString(), CLIStream: uuid.NewString(), DashboardStream: uuid.NewString(), Digest: strings.Repeat("c", 64)}
	exec := func(q string, args ...any) {
		t.Helper()
		if e := db.Exec(q, args...).Error; e != nil {
			t.Fatal(e)
		}
	}
	// Install the commissioned scope objects.
	exec(DeploymentSQL())
	exec(`ALTER TABLE peers ADD ephemeral boolean, ADD ssh_enabled boolean,
 ADD meta_go_os text, ADD meta_flags text;
 CREATE TABLE policies(id text,account_id text,enabled boolean);
 CREATE TABLE group_peers(group_id text,peer_id text,account_id text);
 CREATE TABLE policy_rules(policy_id text,enabled boolean,action text,protocol text,
 authorized_user text,sources text,destinations text,authorized_groups text,
 source_resource text,destination_resource text,session_pub_key text);`)
	exec(hostDDL)

	exec("UPDATE authority_site SET version=2")
	if s.Ready(ctx) == nil {
		t.Fatal("old binary could still admit")
	}
	s.profile = p
	exec(`INSERT INTO authority_deployment(deployment_id,organization_id,config_digest,dashboard_stream,cli_stream,operation_id,predecessor_sha256,review_sha256,readback_sha256,trust_sha256) VALUES(?,?,?,?,?,gen_random_uuid(),'a','b','c','d')`, p.DeploymentID, p.OrganizationID, p.Digest, p.DashboardStream, p.CLIStream)
	if s.Ready(ctx) == nil {
		t.Fatal("absent stream accepted")
	}
	now := time.Now().UnixMilli()
	for aud, stream := range map[string]string{"netbranch-cli": p.CLIStream, "netbranch-dashboard": p.DashboardStream} {
		exec(`INSERT INTO issuer_scope(stream_id,deployment_id,org_id,issuer,audience,epoch,cursor,digest,head_cursor,head_digest,issued_ms,expires_ms,deadline,acknowledged,blocked) VALUES(?,?,?,?,?,1,2,repeat('a',64),2,repeat('a',64),?,?,clock_timestamp()+interval '13 seconds',2,false)`, stream, p.DeploymentID, p.OrganizationID, issuer, aud, now-100, now+14400)
	}
	if e := s.Ready(ctx); e != nil {
		t.Fatal(e)
	}
	return s, db, exec
}

// A least-privileged read role exercises the same bounded query path as
// a runtime connection, without superuser query privileges. Its schema and
// role are unique to this disposable PostgreSQL guest fixture.
func boundedObservation(t *testing.T, s *Store, db *gorm.DB, exec func(string, ...any)) func(string, string, string) (peerObservation, error) {
	t.Helper()
	var schema string
	if err := db.Statement.ConnPool.QueryRowContext(t.Context(), "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	role := "authority_reader_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	exec("CREATE ROLE " + role + " NOLOGIN")
	t.Cleanup(func() {
		if err := db.Exec("DROP OWNED BY " + role + "; DROP ROLE " + role).Error; err != nil {
			t.Error(err)
		}
	})
	exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
	exec("GRANT SELECT ON ALL TABLES IN SCHEMA " + schema + " TO " + role)
	return func(key, operation, kind string) (peerObservation, error) {
		t.Helper()
		tx := db.Begin(&sql.TxOptions{ReadOnly: true})
		if tx.Error != nil {
			t.Fatal(tx.Error)
		}
		defer tx.Rollback()
		if err := tx.Exec("SET LOCAL ROLE " + role).Error; err != nil {
			t.Fatal(err)
		}
		var joinBefore, fromBefore, joinAfter, fromAfter string
		settings := `SELECT current_setting('join_collapse_limit'),current_setting('from_collapse_limit')`
		if err := tx.Statement.ConnPool.QueryRowContext(t.Context(), settings).Scan(&joinBefore, &fromBefore); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
		defer cancel()
		observed, err := s.observePeer(ctx, tx.Statement.ConnPool, key, operation, kind)
		if ctx.Err() != nil && !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expired bounded authority read returned %v", err)
		}
		if ctx.Err() == nil {
			if e := tx.Statement.ConnPool.QueryRowContext(t.Context(), settings).Scan(&joinAfter, &fromAfter); e != nil || joinBefore != joinAfter || fromBefore != fromAfter {
				t.Fatalf("exact planner settings escaped read: %v", e)
			}
		}
		return observed, err
	}
}

func TestAuthorityLiveGeneration(t *testing.T) {
	s, db, exec := upgradedSite(t)
	ctx, p := t.Context(), s.profile
	u := assertion()
	u.SigningKeyID = "unit"
	u.Groups = nil
	exec(`INSERT INTO issuer_subject(stream_id,subject,revision,digest,complete,mapped,mapping_version) VALUES(?,?,3,repeat('d',64),true,true,1)`, p.CLIStream, subject)
	if _, e := s.Resolve(ctx, u); e == nil {
		t.Fatal("unissued credential accepted")
	}
	corr := fingerprint("token", issuer, u.Audience, u.TokenID)
	exec(`INSERT INTO issuer_generation(stream_id,correlation,subject,revision,entitlement,horizon_ms,complete) VALUES(?,?,?,3,repeat('d',64),?,true)`, p.CLIStream, corr, subject, u.ExpiresAt.Unix()*1000)
	s.profile.AdmissionWaitMS = 3000
	fresh := u
	fresh.IssuedAt = time.Now()
	if waited, err := s.AwaitPublication(ctx, fresh); err != nil || waited {
		t.Fatal("already published grant failed readiness")
	}
	if err := s.AwaitReady(ctx); err != nil {
		t.Fatal("ready deployment refused")
	}
	exec(`UPDATE issuer_scope SET blocked=true WHERE stream_id=?`, p.CLIStream)
	timeout, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	if _, err := s.AwaitPublication(timeout, fresh); !errors.Is(err, ErrEvidence) {
		t.Fatal("blocked grant accepted")
	}
	cancel()
	exec(`UPDATE issuer_scope SET blocked=false WHERE stream_id=?`, p.CLIStream)
	unknown := fresh
	unknown.TokenID = uuid.NewString()
	timeout, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
	if _, err := s.AwaitPublication(timeout, unknown); !errors.Is(err, ErrEvidence) {
		t.Fatal("absent grant accepted")
	}
	cancel()
	var changes int64
	if db.Table("authority_receipts").Count(&changes).Error != nil || changes != 0 {
		t.Fatal("readiness created admission state")
	}
	s.profile.AdmissionWaitMS = 0
	original := u
	u, e := s.Resolve(ctx, u)
	if e != nil || u.IssuerRevision != 3 {
		t.Fatalf("resolve %v", e)
	}
	reconcile(t, db, u)
	var keys, operations []string
	for i := 0; i < 2; i++ {
		if i == 1 {
			next := original
			next.TokenID = uuid.NewString()
			exec(`INSERT INTO issuer_generation(stream_id,correlation,subject,revision,entitlement,horizon_ms,complete) VALUES(?,?,?,3,repeat('d',64),?,true)`, p.CLIStream, fingerprint("token", issuer, u.Audience, next.TokenID), subject, next.ExpiresAt.Unix()*1000)
			u, e = s.Resolve(ctx, next)
			if e != nil {
				t.Fatal(e)
			}
			reconcile(t, db, u)
		}
		key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(rune('a'+i)), 32)))
		id := uuid.NewString()
		keys = append(keys, key)
		u.PeerSHA256 = strings.Repeat("f", 64)
		if _, err := s.Begin(ctx, u, uuid.NewString(), key, "register", []byte("mismatch")); !errors.Is(err, ErrDenied) {
			t.Fatal("peer mismatch admitted")
		}
		u.PeerSHA256 = deployment.SHA([]byte("netbranch/resource-peer\x00" + strings.Repeat(string(rune('a'+i)), 32)))
		operation := uuid.NewString()
		operations = append(operations, operation)
		c, err := s.Begin(ctx, u, operation, key, "register", []byte("fixture"))
		if err != nil {
			t.Fatal(err)
		}
		if e := db.Transaction(func(tx *gorm.DB) error {
			if e := c.LockPeer(ctx, tx, key, "register"); e != nil {
				return e
			}
			if e := tx.Exec("INSERT INTO peers(id,account_id,user_id,key) VALUES(?,'account','owner',?)", id, key).Error; e != nil {
				return e
			}
			return c.CommitPeer(ctx, tx, id, key)
		}); e != nil {
			t.Fatal(e)
		}
		if e := c.Commit(ctx, id); e != nil {
			t.Fatal(e)
		}
	}
	if err := s.CheckAccess(ctx, u); err != nil {
		t.Fatalf("current writer: %v", err)
	}
	readBounded := boundedObservation(t, s, db, exec)
	// Complete setup before observing the first fixture checkpoint, so
	// installing test peers does not consume the first offer's lifetime.
	exec(`UPDATE issuer_scope SET
 issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '13 seconds' WHERE stream_id=?`, p.CLIStream)
	grant, e := s.Lease(ctx, keys[0])
	if e != nil {
		t.Fatal(e)
	}
	if observed, err := readBounded(keys[0], operations[0], "register"); err != nil || !observed.deadline.Equal(grant) || !observed.policy.After(time.Now()) {
		t.Fatalf("bounded runtime role changed or refused current receipt: %v", err)
	}
	if observed, err := readBounded("unknown", "", ""); !errors.Is(err, ErrDenied) || !observed.deadline.IsZero() {
		t.Fatalf("bounded runtime role unknown: %v", err)
	}
	horizon, e := s.PolicyHorizon(ctx, keys[0])
	if e != nil || horizon >= grant.Unix() {
		t.Fatal("policy horizon not bounded", e)
	}
	exec(`UPDATE accounts SET network_serial=77 WHERE id='account'`)
	if _, e := s.MapHorizon(ctx, keys[0], 77); e != nil {
		t.Fatal("matching map refused", e)
	}
	afterWithdrawal := exerciseEndpoint(t, s, db, keys, horizon)
	exec(`UPDATE issuer_scope SET
 issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '13 seconds' WHERE stream_id=?`, p.CLIStream)
	exec(`UPDATE accounts SET network_serial=78 WHERE id='account'`)
	if _, e := s.MapHorizon(ctx, keys[0], 77); !errors.Is(e, ErrStaleMap) {
		t.Fatal("stale heartbeat authorized")
	}
	exec(`UPDATE issuer_generation SET retired=true WHERE correlation=?`, corr)
	s.profile.AdmissionWaitMS = 3000
	fresh.IssuedAt = time.Now()
	if _, err := s.AwaitPublication(ctx, fresh); !errors.Is(err, ErrEvidence) {
		t.Fatal("retired grant passed readiness")
	}
	s.profile.AdmissionWaitMS = 0
	if err := s.CheckAccess(ctx, u); err != nil {
		t.Fatalf("unaffected writer: %v", err)
	}
	if _, e := s.Resolve(ctx, original); e == nil {
		t.Fatal("retired bearer admitted")
	}
	if _, e := s.Lease(ctx, keys[0]); e == nil {
		t.Fatal("terminal bearer left a live peer")
	}
	if observed, err := readBounded(keys[0], operations[0], "register"); !errors.Is(err, ErrDenied) || !observed.deadline.IsZero() {
		t.Fatalf("bounded runtime role retired receipt was not terminal: %v", err)
	}
	exec(`INSERT INTO issuer_fence(stream_id,scope,target,subject,reason) VALUES(?,'peer',?,?,'peer_withdrawn')`, p.CLIStream, deployment.SHA([]byte("netbranch/resource-peer\x00"+strings.Repeat("a", 32))), subject)
	if _, e := s.Lease(ctx, keys[0]); e == nil {
		t.Fatal("named withdrawal failed")
	}
	if _, e := s.Lease(ctx, keys[1]); e != nil {
		t.Fatal("unrelated peer withdrawn")
	}
	exec(`UPDATE issuer_scope SET
 issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '13 seconds' WHERE stream_id=?`, p.CLIStream)
	afterWithdrawal()
	exec(`UPDATE issuer_scope SET acknowledged=1 WHERE stream_id=?`, p.CLIStream)
	if _, e := s.Lease(ctx, keys[1]); !errors.Is(e, ErrUnavailable) {
		t.Fatal("unacknowledged head not withheld as retryable", e)
	}
	if _, e := s.Lease(ctx, keys[0]); !errors.Is(e, ErrDenied) {
		t.Fatal("terminal peer not denied during unavailable scope", e)
	}
	// Separate classification observations from the preceding endpoint's
	// never-extended offer deadline. Observe a new signed fixture boundary.
	exec(`UPDATE issuer_scope SET blocked=false,acknowledged=2,
 issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '13 seconds' WHERE stream_id=?`, p.CLIStream)
	grant, e = s.Lease(ctx, keys[1])
	if e != nil {
		t.Fatal(e)
	}
	// Verify both the known-lease/unknown-owner distinction and zero
	// deadlines from a recoverable authority projection. The underlying
	// original committed grant must not be changed or extended.
	checkUnavailable := func() {
		t.Helper()
		if end, err := s.Lease(ctx, keys[1]); !errors.Is(err, ErrUnavailable) || !end.IsZero() {
			t.Fatalf("missing projection misclassified: %v", err)
		}
		if end, err := s.ReceiptStatus(ctx, keys[1], operations[1], "register"); !errors.Is(err, ErrUnavailable) || !end.IsZero() {
			t.Fatalf("committed receipt absence misclassified: %v", err)
		}
		if end, err := s.PolicyHorizon(ctx, keys[1]); !errors.Is(err, ErrUnavailable) || end != 0 {
			t.Fatalf("unavailable policy conveyed a horizon: %v", err)
		}
		if end, err := s.MapHorizon(ctx, keys[1], 0); !errors.Is(err, ErrUnavailable) || end != 0 {
			t.Fatalf("unavailable map conveyed a horizon: %v", err)
		}
		if _, err := s.Lease(ctx, "unknown"); !errors.Is(err, ErrDenied) {
			t.Fatalf("missing identity was not denied: %v", err)
		}
		if _, err := s.ReceiptStatus(ctx, keys[1], operations[0], "register"); !errors.Is(err, ErrDenied) {
			t.Fatalf("foreign receipt was not denied: %v", err)
		}
	}
	exec(`UPDATE issuer_scope SET blocked=true WHERE stream_id=?`, p.CLIStream)
	if observed, err := readBounded(keys[1], operations[1], "register"); !errors.Is(err, ErrUnavailable) || !observed.deadline.IsZero() {
		t.Fatalf("bounded runtime role pending receipt: %v", err)
	}
	checkUnavailable()
	exec(`UPDATE issuer_scope SET blocked=false,deadline=clock_timestamp()-interval '1 second' WHERE stream_id=?`, p.CLIStream)
	checkUnavailable()
	// A known withdrawn or no longer reconciled subject is not an
	// otherwise-current lease even if the checkpoint is also unavailable.
	exec(`UPDATE issuer_subject SET mapped=false WHERE stream_id=? AND subject=?`, p.CLIStream, subject)
	if _, err := s.Lease(ctx, keys[1]); !errors.Is(err, ErrDenied) {
		t.Fatalf("unmapped entitlement misclassified: %v", err)
	}
	exec(`UPDATE issuer_subject SET mapped=true WHERE stream_id=? AND subject=?`, p.CLIStream, subject)
	// The known terminal first generation stays denied even while the
	// unrelated second generation has an unavailable checkpoint.
	if _, err := s.Lease(ctx, keys[0]); !errors.Is(err, ErrDenied) {
		t.Fatalf("retired generation was not terminal: %v", err)
	}
	// A real PostgreSQL lock must cause unavailable, not a permanent login
	// expired state. No successful deadline can escape the query context.
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	if err := tx.Exec("LOCK TABLE authority_site IN ACCESS EXCLUSIVE MODE").Error; err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	q, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	end, err := s.Lease(q, keys[1])
	cancel()
	tx.Rollback()
	if !errors.Is(err, ErrUnavailable) || !end.IsZero() {
		t.Fatalf("database timeout misclassified: %v", err)
	}
	exec(`UPDATE issuer_scope SET blocked=false,
 issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '13 seconds' WHERE stream_id=?`, p.CLIStream)
	if restored, err := s.Lease(ctx, keys[1]); err != nil || !restored.Equal(grant) {
		t.Fatalf("fresh observation altered the original lease: %v", err)
	}
	horizon, e = s.PolicyHorizon(ctx, keys[1])
	if e != nil || horizon >= grant.Unix() {
		t.Fatal("restored horizon not bounded", e)
	}
	// The placed lease sweep never treats a temporary browser peer as a CLI
	// lease. It must retain the unaffected current key and fence the retired
	// one using the exact canonical CLI view.
	if _, err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	var oldVisible, newVisible bool
	if e := db.Statement.ConnPool.QueryRowContext(ctx, `SELECT advertised FROM authority_leases WHERE peer_key=$1`, keys[0]).Scan(&oldVisible); e != nil {
		t.Fatal(e)
	}
	if e := db.Statement.ConnPool.QueryRowContext(ctx, `SELECT advertised FROM authority_leases WHERE peer_key=$1`, keys[1]).Scan(&newVisible); e != nil {
		t.Fatal(e)
	}
	if oldVisible || !newVisible {
		t.Fatal("placed sweep diverged from canonical CLI leases")
	}
	var n int64
	if db.Table("authority_audit").Count(&n).Error != nil || n != 4 {
		t.Fatal("missing local transactional receipts", n)
	}
}

// Exercise the complete PostgreSQL projection, including local reviewed
// bindings. Protocol vectors alone do not cover connector or group drift.
func TestCurrentGroupProjection(t *testing.T) {
	s, db, exec := upgradedSite(t)
	p, ctx := s.profile, t.Context()
	stream := p.CLIStream
	s.profile.AdmissionWaitMS = 3000
	// Each independent projection case uses a fresh fixture observation. Keep
	// the production head limit and admission bound unchanged.
	publish := func() {
		now := time.Now().UnixMilli()
		exec(`UPDATE issuer_scope SET issued_ms=?,expires_ms=?, deadline=clock_timestamp()+interval '13 seconds' WHERE stream_id=?`, now-100, now+14400, stream)
	}
	exec(`INSERT INTO groups(id,account_id,name,issued)
   SELECT 'dept-'||to_char(i,'FM00'),'account','Team-'||to_char(i,'FM00'),'jwt'
   FROM generate_series(1,65) i`)
	exec(`INSERT INTO authority_groups(account_id,label,group_id)
   SELECT account_id,name,id FROM groups WHERE id LIKE 'dept-%'`)
	exec(`INSERT INTO issuer_group_map(stream_id,account_id,connector_id,resource_id,mapping_version,label_sha256,group_id)
   SELECT ?, account_id,?,gen_random_uuid(),4,encode(sha256(convert_to(label,'UTF8')),'hex'),group_id
   FROM authority_groups WHERE group_id LIKE 'dept-%'`, stream, uuid.NewString())
	source := assertion()
	source.SigningKeyID = "unit"
	source.Groups = nil
	for revision, n := range []int{0, 1, 63, 64, 65} {
		u := source
		u.TokenID = uuid.NewString()
		for i := 1; i <= n; i++ {
			u.Groups = append(u.Groups, fmt.Sprintf("Team-%02d", i))
		}
		exec(`DELETE FROM issuer_members WHERE stream_id=?`, stream)
		exec(`INSERT INTO issuer_members(stream_id,subject,connector_id,resource_id,label_sha256)
   SELECT stream_id,?,connector_id,resource_id,label_sha256 FROM issuer_group_map
   WHERE stream_id=? ORDER BY group_id LIMIT ?`, subject, stream, n)
		exec(`INSERT INTO issuer_subject(stream_id,subject,revision,digest,complete,mapped,mapping_version,member_count)
   VALUES(?,?,?,repeat('d',64),true,true,4,?)
   ON CONFLICT(stream_id,subject) DO UPDATE SET revision=excluded.revision,member_count=excluded.member_count`, stream, subject, revision+1, n)
		exec(`INSERT INTO issuer_generation(stream_id,correlation,subject,revision,entitlement,horizon_ms,complete)
   VALUES(?,?,?,?,repeat('d',64),?,true)`, stream, fingerprint("token", issuer, u.Audience, u.TokenID), subject, revision+1, u.ExpiresAt.Unix()*1000)
		publish()
		got, err := s.Resolve(ctx, u)
		if n > 64 {
			if err == nil {
				t.Fatal("over-cap roster accepted")
			}
			continue
		}
		if err != nil || !slices.Equal(got.Groups, u.Groups) {
			t.Fatalf("current roster size %d: %v", n, err)
		}
		reconcile(t, db, got)
		if n != 1 {
			continue
		}
		if _, err := s.Resolve(ctx, source); err == nil {
			t.Fatal("absent issuance accepted")
		}
		drift := func(q, restore string) {
			t.Helper()
			exec(q)
			publish()
			if _, err := s.Resolve(ctx, u); err == nil {
				t.Fatal("drifted membership accepted")
			}
			exec(restore)
			publish()
			if _, err := s.Resolve(ctx, u); err != nil {
				t.Fatal("intact mapping refused after restoration", err)
			}
		}
		drift("UPDATE groups SET name='renamed' WHERE id='dept-01'", "UPDATE groups SET name='Team-01' WHERE id='dept-01'")
		drift("UPDATE groups SET name='Team-01' WHERE id='g2'", "UPDATE groups SET name='Admin' WHERE id='g2'")
		drift("UPDATE issuer_members SET connector_id=gen_random_uuid()", "UPDATE issuer_members m SET connector_id=g.connector_id FROM issuer_group_map g WHERE g.resource_id=m.resource_id")
		drift("UPDATE issuer_subject SET mapped=false", "UPDATE issuer_subject SET mapped=true")
		drift("UPDATE issuer_subject SET revision=91", "UPDATE issuer_subject SET revision=2")
	}
	var intact bool
	if err := db.Raw(`SELECT EXISTS(SELECT FROM groups WHERE id='g2' AND issued='api' AND name='Admin')`).Scan(&intact).Error; err != nil || !intact {
		t.Fatal("manual group changed")
	}
}
