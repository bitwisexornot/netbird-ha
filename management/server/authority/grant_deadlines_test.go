// grant_deadlines_test.go|management/server/authority/grant_deadlines_test.go|rev 4.1.0
package authority

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"gorm.io/gorm"
)

//go:embed endpoint_policy.sql
var endpointFixture string

func exerciseEndpoint(t *testing.T, s *Store, db *gorm.DB, keys []string, horizon int64) func() {
	t.Helper()
	ctx := t.Context()
	hello := &rpc.EndpointHello{Version: 1, Boot: bytes.Repeat([]byte{1}, 32), Connection: bytes.Repeat([]byte{2}, 32)}
	observer, remote := keys[1], keys[0]
	snapshot := &rpc.NetworkMap{Serial: 77, FirewallRulesIsEmpty: true, RoutesFirewallRulesIsEmpty: true,
		RemotePeers: []*rpc.RemotePeerConfig{{WgPubKey: remote, AllowedIps: []string{"100.84.0.9/32"}}}}
	hosts, digest, e := endpoint.Snapshot(snapshot, observer)
	if e != nil {
		t.Fatal(e)
	}
	offer := func(prev *rpc.EndpointFrame) (*rpc.EndpointFrame, error) {
		return s.OfferEndpoint(ctx, observer, hello, prev, snapshot.Serial, digest, hosts, horizon)
	}
	if _, e := offer(nil); e == nil {
		t.Fatal("endpoint policy enabled without profile")
	}
	s.profile.EndpointPolicy = 1
	defer func() { s.profile.EndpointPolicy = 0 }()
	if s.Ready(ctx) == nil {
		t.Fatal("missing projection accepted")
	}
	if e := db.Exec(endpointFixture).Error; e != nil {
		t.Fatal(e)
	}
	if e := s.Ready(ctx); e != nil {
		t.Fatal(e)
	}
	// Complete schema setup before measuring the first actual offer.
	if e := db.Exec(`UPDATE issuer_scope SET
 issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '13 seconds' WHERE audience='netbranch-cli'`).Error; e != nil {
		t.Fatal(e)
	}
	horizon, e = s.MapHorizon(ctx, observer, 77)
	if e != nil {
		t.Fatal(e)
	}
	f, e := offer(nil)
	if e != nil || f.Cursor != 2 || f.Epoch != 1 || len(f.Grants) != 1 || f.Grants[0].Expires <= 0 || f.Grants[0].Expires > horizon {
		t.Fatalf("missing remote grant: %v", e)
	}
	if _, e := offer(f); e == nil {
		t.Fatal("heartbeat before acknowledgment")
	}
	stop, cancel := context.WithCancel(ctx)
	cancel()
	if s.WaitEndpoint(stop, observer, f) == nil {
		t.Fatal("canceled wait accepted")
	}
	r := &rpc.EndpointReceipt{Challenge: f.Challenge, FrameDigest: endpoint.Digest(f), InstalledMap: digest}
	if s.AcknowledgeEndpoint(ctx, remote, r) == nil {
		t.Fatal("wrong recipient")
	}
	r.InstalledMap = hello.Boot
	if s.AcknowledgeEndpoint(ctx, observer, r) == nil {
		t.Fatal("wrong installation")
	}
	r.InstalledMap = digest
	if e := s.AcknowledgeEndpoint(ctx, observer, r); e != nil {
		t.Fatal(e)
	}
	if s.AcknowledgeEndpoint(ctx, observer, r) == nil {
		t.Fatal("receipt replay")
	}
	if e := s.WaitEndpoint(ctx, observer, f); e != nil {
		t.Fatal(e)
	}
	return func() {
		t.Helper()
		s.profile.EndpointPolicy = 1
		defer func() { s.profile.EndpointPolicy = 0 }()
		// New map issuance can observe a fresh checkpoint, but the prior
		// already-acknowledged offer remains byte-for-byte unchanged.
		horizon, e = s.MapHorizon(ctx, observer, 78)
		if e != nil {
			t.Fatal("fresh serial not available", e)
		}
		if _, e := offer(f); e != ErrStaleMap {
			t.Fatal("stale account serial misclassified", e)
		}
		snapshot.Serial = 78
		digest = endpoint.Digest(snapshot)
		next, e := offer(f)
		if e != nil || next.Sequence != 2 || next.Grants[0].Expires != 0 {
			t.Fatalf("expired remote still active: %v", e)
		}

		if s.AcknowledgeEndpoint(ctx, observer, r) == nil {
			t.Fatal("stale receipt")
		}
		if s.WaitEndpoint(ctx, observer, f) == nil {
			t.Fatal("superseded frame accepted")
		}
		if e := db.Exec("UPDATE accounts SET network_serial=79 WHERE id='account'").Error; e != nil {
			t.Fatal(e)
		}
		// Replacement is a new definitely-unsent offer. The old offer's
		// deadline must still be valid, but its value is never rewritten.
		if e := db.Exec(`UPDATE issuer_scope SET
 issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '13 seconds' WHERE audience='netbranch-cli'`).Error; e != nil {
			t.Fatal(e)
		}
		horizon, e = s.MapHorizon(ctx, observer, 79)
		if e != nil || next.Deadline <= time.Now().Unix() {
			t.Fatalf("replacement fixture timing: old remaining=%d new horizon=%d err=%v", next.Deadline-time.Now().Unix(), horizon-time.Now().Unix(), e)
		}
		snapshot.Serial = 79
		digest = endpoint.Digest(snapshot)
		replace := func() (*rpc.EndpointFrame, error) {
			return s.ReplaceUnsentEndpoint(ctx, observer, hello, next, snapshot.Serial, digest, hosts, horizon)
		}
		newer, e := replace()
		if e != nil || newer.Sequence != next.Sequence || newer.Serial != 79 || bytes.Equal(newer.Challenge, next.Challenge) || newer.Grants[0].Expires != 0 {
			t.Fatalf("replacement lost sequence, scope or fresh challenge: %v", e)
		}
		if _, e = replace(); e == nil {
			t.Fatal("superseded offer replaced twice")
		}
		if e = s.AcknowledgeEndpoint(ctx, observer, &rpc.EndpointReceipt{Challenge: newer.Challenge, FrameDigest: endpoint.Digest(newer), InstalledMap: newer.MapDigest}); e != nil {
			t.Fatalf("replacement not acknowledged (remaining=%d): %v", newer.Deadline-time.Now().Unix(), e)
		}
		if e = s.AcknowledgeEndpoint(ctx, observer, &rpc.EndpointReceipt{Challenge: next.Challenge, FrameDigest: endpoint.Digest(next), InstalledMap: next.MapDigest}); e == nil {
			t.Fatal("replaced offer accepted")
		}
		if e := db.Exec("UPDATE accounts SET network_serial=80 WHERE id='account'").Error; e != nil {
			t.Fatal(e)
		}
		next = newer
		snapshot.Serial = 80
		digest = endpoint.Digest(snapshot)
		if _, e = replace(); e == nil {
			t.Fatal("acknowledged offer replaced")
		}
		// New connection, fresh fixture checkpoint, no change to the old
		// frame or its original signed expiry.
		if e := db.Exec(`UPDATE issuer_scope SET
 issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '13 seconds' WHERE audience='netbranch-cli'`).Error; e != nil {
			t.Fatal(e)
		}
		horizon, e = s.MapHorizon(ctx, observer, 80)
		if e != nil {
			t.Fatal(e)
		}
		hello = &rpc.EndpointHello{Version: 1, Boot: bytes.Repeat([]byte{1}, 32), Connection: bytes.Repeat([]byte{3}, 32)}
		f, e = offer(nil)
		if e != nil {
			t.Fatal("new independent offer refused", e)
		}
		r = &rpc.EndpointReceipt{Challenge: f.Challenge, FrameDigest: endpoint.Digest(f), InstalledMap: f.MapDigest}
		if e := db.Exec("UPDATE issuer_scope SET blocked=true WHERE audience='netbranch-cli'").Error; e != nil {
			t.Fatal(e)
		}
		if e := s.AcknowledgeEndpoint(ctx, observer, r); !errors.Is(e, ErrUnavailable) {
			t.Fatal("temporary projection consumed or terminally denied authentic receipt", e)
		}
		if _, e := offer(f); !errors.Is(e, ErrUnavailable) {
			t.Fatal("temporary projection issued or terminally denied an offer", e)
		}
		if e := db.Exec("UPDATE issuer_scope SET blocked=false WHERE audience='netbranch-cli'").Error; e != nil {
			t.Fatal(e)
		}
		var applied bool
		if e := db.Raw("SELECT applied_at IS NOT NULL FROM authority_endpoint_current WHERE peer_key=?", observer).Scan(&applied).Error; e != nil || applied {
			t.Fatal("unavailable scope consumed the authentic receipt", e)
		}
		if e := s.AcknowledgeEndpoint(ctx, observer, r); e != nil {
			t.Fatal("scope recovery failed to confirm original installation", e)
		}
		// Allow a real, short second offer to expire without ever dispatching
		// it. The live user did not log out. A fresh stream remains required.
		horizon = time.Now().Unix() + 3
		next, e = offer(f)
		if e != nil {
			t.Fatal(e)
		}
		if e := db.Exec("UPDATE accounts SET network_serial=81 WHERE id='account'").Error; e != nil {
			t.Fatal(e)
		}
		time.Sleep(time.Until(time.Unix(next.Deadline, 0)))
		if e := db.Exec(`UPDATE issuer_scope SET
 issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '13 seconds' WHERE audience='netbranch-cli'`).Error; e != nil {
			t.Fatal(e)
		}
		snapshot.Serial = 81
		digest = endpoint.Digest(snapshot)
		horizon, e = s.MapHorizon(ctx, observer, 81)
		if e != nil {
			t.Fatal(e)
		}
		if issued, err := replace(); issued != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatal("elapsed unsent offer authorized or classified as logout", err)
		}
		next.Challenge[0] ^= 1
		if issued, err := replace(); issued != nil || !errors.Is(err, ErrDenied) {
			t.Fatal("changed expired offer treated as recoverable", err)
		}
		next.Challenge[0] ^= 1
		var intact bool
		if e := db.Raw(`SELECT EXISTS(SELECT FROM authority_endpoint_current
 WHERE peer_key=? AND challenge=? AND sequence=? AND applied_at IS NULL AND deadline<=clock_timestamp())`,
			observer, next.Challenge, next.Sequence).Scan(&intact).Error; e != nil || !intact {
			t.Fatal("rejected replacement modified the offer", e)
		}
		t.Log("current observer retained a zero grant after targeted peer withdrawal, one-use receipt, changed map and wrong recipient refusal")
	}
}
