// grant_deadlines_test.go|management/server/authority/grant_deadlines_test.go|rev 4.0.0
package authority

import (
	"bytes"
	"context"
	_ "embed"
	"testing"

	"github.com/netbirdio/netbird/shared/management/endpoint"
	rpc "github.com/netbirdio/netbird/shared/management/proto"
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
		t.Log("current observer retained a zero grant after targeted peer withdrawal, one-use receipt, changed map and wrong recipient refusal")
	}
}
