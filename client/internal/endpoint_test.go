// endpoint_test.go|client/internal/endpoint_test.go|rev 2.1.0
package internal

import (
	"bytes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
)

func TestPeerLeaseExtensionCannotRenewStaleMap(t *testing.T) {
	now := time.Now()
	l := newPeerLease()
	until := now.Add(5 * time.Second).Unix()
	human := timestamppb.New(now.Add(time.Minute))
	if !l.authorize(human, until, true, now) {
		t.Fatal("initial login")
	}
	if !l.authorize(timestamppb.New(now.Add(2*time.Minute)), until+7, true, now.Add(time.Second)) {
		t.Fatal("extension")
	}
	if l.wall.Unix() <= human.Seconds || l.effective().Unix() != until {
		t.Fatal("extension refreshed the network policy")
	}
	if l.authorize(human, until+10, true, now.Add(6*time.Second)) {
		t.Fatal("late response revived policy")
	}
}

func TestPeerLeaseDirectPolicy(t *testing.T) {
	const remote = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	l := newPeerLease()
	l.direct, l.local = true, "receiver"
	l.policy = time.Now().Add(10 * time.Second)
	l.epoch, l.cursor = 2, 3
	m := &rpc.NetworkMap{Serial: 8, FirewallRulesIsEmpty: true, RoutesFirewallRulesIsEmpty: true,
		RemotePeers: []*rpc.RemotePeerConfig{{WgPubKey: remote, AllowedIps: []string{"100.91.2.1/32", "fd42::4/128"}}}}
	hosts, digest, err := endpoint.Snapshot(m, l.local)
	if err != nil || !l.revision.accept(m) {
		t.Fatal("valid snapshot", err)
	}
	l.hosts = hosts
	frame := &rpc.EndpointFrame{Serial: 8, Cursor: 3, Epoch: 2, Recipient: l.local, MapDigest: digest,
		Deadline: l.policy.Unix(), Grants: []*rpc.EndpointGrant{{PeerKey: remote, Expires: l.policy.Unix() - 1}}}
	peers, ok := l.directPeers(frame)
	if !ok || len(peers) != 1 || len(peers[0].Addresses) != 2 {
		t.Fatal("direct grant missing")
	}
	for _, mutate := range []func(*rpc.EndpointFrame){
		func(f *rpc.EndpointFrame) { f.Serial-- }, func(f *rpc.EndpointFrame) { f.Cursor-- },
		func(f *rpc.EndpointFrame) { f.Epoch-- }, func(f *rpc.EndpointFrame) { f.Deadline++ },
		func(f *rpc.EndpointFrame) { f.Recipient = "other" }, func(f *rpc.EndpointFrame) { f.Grants = nil },
		func(f *rpc.EndpointFrame) { f.MapDigest = bytes.Repeat([]byte{1}, 32) },
		func(f *rpc.EndpointFrame) {
			f.Grants = []*rpc.EndpointGrant{{PeerKey: remote, Expires: f.Deadline + 1}}
		},
	} {
		altered := proto.Clone(frame).(*rpc.EndpointFrame)
		mutate(altered)
		if _, ok := l.directPeers(altered); ok {
			t.Fatal("accepted altered commitment")
		}
	}
	frame.Grants[0].Expires = 0
	if denied, ok := l.directPeers(frame); !ok || !denied[0].Until.IsZero() {
		t.Fatal("withdrawal failed")
	}
	m.RemotePeers[0].AllowedIps = []string{"100.91.2.0/24"}
	if _, _, err := endpoint.Snapshot(m, l.local); err == nil {
		t.Fatal("route treated as a host")
	}
}

// The two response paths race in production. The peer lock must make either
// arrival order converge on the newer Sync horizon, never the extension's.
func TestPeerLeaseConcurrentRenewalAndSync(t *testing.T) {
	for attempt := 0; attempt < 20; attempt++ {
		l := newPeerLease()
		now := time.Now()
		local := timestamppb.New(now.Add(time.Minute))
		renewed := timestamppb.New(now.Add(2 * time.Minute))
		if !l.authorize(local, now.Unix()+4, true, now) {
			t.Fatal("initial login")
		}
		start := make(chan struct{})
		type outcome struct {
			path string
			ok   bool
		}
		results := make(chan outcome, 2)
		go func() {
			<-start
			results <- outcome{"interactive", l.authorize(renewed, now.Unix()+13, true, time.Now())}
		}()
		go func() { <-start; results <- outcome{"sync", l.authorize(nil, now.Unix()+8, false, time.Now())} }()
		close(start)
		seen := map[string]bool{}
		for range 2 {
			select {
			case result := <-results:
				if !result.ok || seen[result.path] {
					t.Fatalf("invalid %s transition", result.path)
				}
				seen[result.path] = true
			case <-time.After(time.Second):
				t.Fatal("renewal/Sync lock stalled")
			}
		}
		if l.effective().Unix() != now.Unix()+8 || !l.wall.Equal(renewed.AsTime()) {
			t.Fatal("wrong policy or human deadline")
		}
	}
}
