// current_test.go|management/server/authority/current_test.go|rev 2.0.0

package authority

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/netbirdio/netbird/management/server/deployment"
	"gorm.io/gorm"
)

func TestAuthorityLiveGeneration(t *testing.T) {
	s, db := fixture(t)
	ctx := t.Context()
	p := deployment.Profile{Version: 2, DeploymentID: uuid.NewString(), OrganizationID: uuid.NewString(), CLIStream: uuid.NewString(), DashboardStream: uuid.NewString(), Digest: strings.Repeat("c", 64)}
	exec := func(q string, args ...any) {
		t.Helper()
		if e := db.Exec(q, args...).Error; e != nil {
			t.Fatal(e)
		}
	}
	// Use the exact offline upgrade batch. Receipts and owners must survive.
	exec(UpgradeSQL())
	if s.Ready(ctx) == nil {
		t.Fatal("old binary could still admit")
	}
	s.profile = p
	exec(`INSERT INTO authority_deployment(deployment_id,organization_id,config_digest,dashboard_stream,cli_stream,operation_id,predecessor_sha256,review_sha256,readback_sha256,trust_sha256) VALUES(?,?,?,?,?,gen_random_uuid(),'a','b','c','d')`, p.DeploymentID, p.OrganizationID, p.Digest, p.DashboardStream, p.CLIStream)
	if s.Ready(ctx) == nil {
		t.Fatal("absent stream accepted")
	}
	now := time.Now().UnixMilli()
	for aud, stream := range map[string]string{"netbird-cli": p.CLIStream, "netbird-dashboard": p.DashboardStream} {
		exec(`INSERT INTO issuer_scope(stream_id,deployment_id,org_id,issuer,audience,epoch,cursor,digest,head_cursor,head_digest,issued_ms,expires_ms,deadline,acknowledged,blocked) VALUES(?,?,?,?,?,1,2,repeat('a',64),2,repeat('a',64),?,?,clock_timestamp()+interval '13 seconds',2,false)`, stream, p.DeploymentID, p.OrganizationID, issuer, aud, now-100, now+14400)
	}
	if e := s.Ready(ctx); e != nil {
		t.Fatal(e)
	}
	u := assertion()
	u.SigningKeyID = "unit"
	u.Groups = nil
	exec(`INSERT INTO issuer_subject(stream_id,subject,revision,digest,complete,mapped,mapping_version) VALUES(?,?,3,repeat('d',64),true,true,1)`, p.CLIStream, subject)
	if _, e := s.Resolve(ctx, u); e == nil {
		t.Fatal("unissued credential accepted")
	}
	corr := fingerprint("token", issuer, u.Audience, u.TokenID)
	exec(`INSERT INTO issuer_generation(stream_id,correlation,subject,revision,entitlement,horizon_ms,complete) VALUES(?,?,?,3,repeat('d',64),?,true)`, p.CLIStream, corr, subject, u.ExpiresAt.Unix()*1000)
	original := u
	u, e := s.Resolve(ctx, u)
	if e != nil || u.IssuerRevision != 3 {
		t.Fatalf("resolve %v", e)
	}
	reconcile(t, db, u)
	var keys []string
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
		c, err := s.Begin(ctx, u, uuid.NewString(), key, "register", []byte("fixture"))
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
	grant, e := s.Lease(ctx, keys[0])
	if e != nil {
		t.Fatal(e)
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
	exec(`UPDATE accounts SET network_serial=78 WHERE id='account'`)
	if _, e := s.MapHorizon(ctx, keys[0], 77); e == nil {
		t.Fatal("stale heartbeat authorized")
	}
	exec(`UPDATE issuer_generation SET retired=true WHERE correlation=?`, corr)
	if err := s.CheckAccess(ctx, u); err != nil {
		t.Fatalf("unaffected writer: %v", err)
	}
	if _, e := s.Resolve(ctx, original); e == nil {
		t.Fatal("retired bearer admitted")
	}
	if end, e := s.Lease(ctx, keys[0]); e != nil || !end.Equal(grant) {
		t.Fatal("bearer retirement changed peer")
	}
	exec(`INSERT INTO issuer_fence(stream_id,scope,target,subject,reason) VALUES(?,'peer',?,?,'peer_withdrawn')`, p.CLIStream, deployment.SHA([]byte("netbird-ha/v1/resource-peer\x00"+strings.Repeat("a", 32))), subject)
	if _, e := s.Lease(ctx, keys[0]); e == nil {
		t.Fatal("named withdrawal failed")
	}
	if _, e := s.Lease(ctx, keys[1]); e != nil {
		t.Fatal("unrelated peer withdrawn")
	}
	afterWithdrawal()
	exec(`UPDATE issuer_scope SET acknowledged=1 WHERE stream_id=?`, p.CLIStream)
	if _, e := s.Lease(ctx, keys[1]); e == nil {
		t.Fatal("unacknowledged head accepted")
	}
	var n int64
	if db.Table("authority_audit").Count(&n).Error != nil || n != 4 {
		t.Fatal("missing local transactional receipts", n)
	}
}
