// peer_lease_test.go | client/internal/peer_lease_test.go | rev 2.0.0
package internal

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

func TestPeerLeaseBounds(t *testing.T) {
	now := time.Now()
	ts := func(d time.Duration) *timestamppb.Timestamp { return timestamppb.New(now.Add(d)) }
	for _, bad := range []*timestamppb.Timestamp{nil, ts(-time.Second), ts(0), ts(2 * time.Hour), {Seconds: 1 << 56}} {
		if newPeerLease().update(bad, true, now) {
			t.Error("invalid deadline accepted")
		}
	}
	l := newPeerLease()
	if !l.update(ts(20*time.Second), true, now) || !l.update(ts(time.Minute), false, now) || l.remaining(now) > 20*time.Second || l.remaining(now) < 19*time.Second {
		t.Fatal("sync extended the peer lease")
	}
	if !l.update(ts(time.Minute), true, now) || l.remaining(now) > time.Minute || l.remaining(now) < 59*time.Second {
		t.Fatal("explicit renewal failed")
	}
	if !l.update(ts(15*time.Second), false, now) || l.remaining(now) > 15*time.Second || l.remaining(now) < 14*time.Second {
		t.Fatal("shorter lease ignored")
	}
	if l.update(ts(time.Minute), true, now.Add(16*time.Second)) {
		t.Fatal("late renewal resurrected expired peer")
	}
}
func TestPeerLeaseCancelsDisconnectedEngine(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now()
	l := newPeerLease()
	if !l.update(timestamppb.New(now.Add(75*time.Millisecond)), true, now) {
		t.Fatal("valid lease rejected")
	}
	go l.watch(ctx, cancel)
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("engine not canceled at deadline")
	}
}

func TestPeerLeaseOnlineHorizon(t *testing.T) {
	now := time.Now()
	end := timestamppb.New(now.Add(time.Minute))
	horizon := now.Add(10 * time.Second).Unix()
	l := newPeerLease()
	if !l.authorize(end, horizon, true, now) {
		t.Fatal("login refused")
	}
	if l.remaining(now) > 10*time.Second {
		t.Fatal("online horizon not enforced")
	}
	if !l.authorize(end, horizon+10, false, now) || l.remaining(now) < 18*time.Second {
		t.Fatal("live heartbeat did not refresh policy")
	}
	if !l.authorize(timestamppb.New(now.Add(time.Hour)), horizon+120, false, now) || l.remaining(now) > time.Minute {
		t.Fatal("heartbeat extended enrollment")
	}
	if l.authorize(end, 0, false, now) {
		t.Fatal("policy downgrade accepted")
	}
	if l.authorize(end, horizon, true, now) {
		t.Fatal("expired policy revived")
	}
	for _, test := range []struct{ wall, boot time.Duration }{
		{time.Second, 12 * time.Second}, {12 * time.Second, time.Second}, {-time.Second, time.Second}, {0, -time.Second},
	} {
		l := newPeerLease()
		if !l.authorize(end, horizon, true, now) {
			t.Fatal("login refused")
		}
		if d := l.remainingAt(now.Add(test.wall), l.bootStart+test.boot); d != 0 {
			t.Errorf("clock discontinuity accepted: %v", d)
		}
	}
}

func TestPeerLeaseMapRevision(t *testing.T) {
	var r policyRevision
	a := &mgmProto.NetworkMap{Serial: 7, FirewallRulesIsEmpty: true, RoutesFirewallRulesIsEmpty: true}
	if !r.accept(a) {
		t.Fatal("initial revision refused")
	}
	if !r.accept(a) {
		t.Fatal("idempotent replay refused")
	}
	a.Serial = 6
	if r.accept(nil) || r.accept(a) {
		t.Fatal("stale or missing revision accepted")
	}
	a.Serial = 7
	a.RemotePeersIsEmpty = true
	if r.accept(a) {
		t.Fatal("stale or inconsistent revision accepted")
	}
	a.Serial = 8
	if !r.accept(a) {
		t.Fatal("new policy refused")
	}
}

func TestPeerLeaseManagedFirewallMarkers(t *testing.T) {
	// Exercise both rule lists independently, including the mixed cases
	// where one list has rules and the other must explicitly declare none.
	for bits := 0; bits < 16; bits++ {
		peerRules, routeRules := bits&1 != 0, bits&2 != 0
		peerEmpty, routeEmpty := bits&4 != 0, bits&8 != 0
		m := &mgmProto.NetworkMap{Serial: 2, FirewallRulesIsEmpty: peerEmpty, RoutesFirewallRulesIsEmpty: routeEmpty}
		if peerRules {
			m.FirewallRules = []*mgmProto.FirewallRule{{}}
		}
		if routeRules {
			m.RoutesFirewallRules = []*mgmProto.RouteFirewallRule{{}}
		}
		var r policyRevision
		want := peerRules != peerEmpty && routeRules != routeEmpty
		if r.accept(m) != want {
			t.Errorf("unexpected decision for peer rules=%t empty=%t, route rules=%t empty=%t", peerRules, peerEmpty, routeRules, routeEmpty)
		}
		if !want && r.seen {
			t.Error("invalid map advanced the policy revision")
		}
	}
}
