// peer_lease_test.go | client/internal/peer_lease_test.go | rev 4.0.0
package internal

import (
	"context"
	"fmt"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	mgmProto "github.com/bitwisexornot/netbranch/shared/management/proto"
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

func TestPeerLeaseInstalledBeforeReady(t *testing.T) {
	l := newPeerLease()
	l.direct = true
	now := time.Now()
	if !l.authorize(timestamppb.New(now.Add(time.Minute)), now.Add(10*time.Second).Unix(), true, now) {
		t.Fatal("initial login")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if l.waitForInstallation(ctx) {
		t.Fatal("reported ready before confirmation")
	}
	l.confirmInstallation()
	l.confirmInstallation()
	if !l.waitForInstallation(t.Context()) {
		t.Fatal("did not report ready after confirmation")
	}
	l.close()
	if l.waitForInstallation(t.Context()) || !l.retryDeadline(time.Now()).IsZero() {
		t.Fatal("revived after explicit close")
	}
}

func TestPeerLeasePolicyTimeoutRequiresNewLogin(t *testing.T) {
	l := newPeerLease()
	now := time.Now()
	if !l.authorize(timestamppb.New(now.Add(time.Minute)), now.Add(2*time.Second).Unix(), true, now) {
		t.Fatal("initial login")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	go l.watch(ctx, cancel)
	<-ctx.Done()
	if l.retryDeadline(time.Now()).IsZero() || !l.retryDeadline(now.Add(time.Minute)).IsZero() || l.remaining(time.Now()) > 0 {
		t.Fatal("timeout exceeded the original human deadline or reused old state")
	}
	if l.authorize(timestamppb.New(now.Add(time.Minute)), now.Add(10*time.Second).Unix(), true, time.Now()) {
		t.Fatal("reused expired state")
	}
}

func TestPeerLeaseForwardClockBudget(t *testing.T) {
	now := time.Now()
	mk := func() *peerLease {
		l := newPeerLease()
		if !l.update(timestamppb.New(now.Add(time.Minute)), true, now) {
			t.Fatal("login")
		}
		return l
	}
	l := mk()
	if left := l.remainingAt(now.Add(5*time.Second), l.bootStart+2*time.Second); left != 55*time.Second {
		t.Fatalf("forward step: %v", left)
	}
	if l.bootExpiry != l.bootStart+57*time.Second {
		t.Fatal("forward step did not tighten boot expiry")
	}
	if left := l.remainingAt(now.Add(5500*time.Millisecond), l.bootStart+3*time.Second); left > 54*time.Second || left <= 0 {
		t.Fatalf("time returned by slew: %v", left)
	}
	if l.remainingAt(now.Add(5600*time.Millisecond), l.bootStart+2*time.Second) > 0 {
		t.Fatal("backward boot step")
	}
	for _, skew := range []time.Duration{-2 * time.Second, 6 * time.Second} {
		l = mk()
		if l.remainingAt(now.Add(10*time.Second+skew), l.bootStart+10*time.Second) > 0 {
			t.Fatal("unsafe discontinuity")
		}
	}
}

func TestPeerLeaseCommittedRenewalNeedsFreshMap(t *testing.T) {
	now := time.Now()
	reply := &mgmProto.ExtendAuthSessionResponse{SessionExpiresAt: timestamppb.New(now.Add(2 * time.Minute)), PolicyExpiresAt: now.Add(14 * time.Second).Unix()}
	for _, tc := range []struct {
		name  string
		close bool
		skew  time.Duration
		want  bool
	}{
		{"elapsed first", false, 0, true}, {"operator close", true, 0, false}, {"boot rollback", false, -5 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newPeerLease()
			if !l.authorize(timestamppb.New(now.Add(time.Minute)), now.Add(4*time.Second).Unix(), true, now) {
				t.Fatal("login")
			}
			if tc.close {
				l.close()
			}
			l.elapsed = now.Add(3 * time.Second)
			at := now.Add(3 * time.Second)
			if left := l.remainingAt(at, l.bootStart+3*time.Second+tc.skew); left != 0 {
				t.Fatal("old policy still permitted")
			}
			l.close()
			if l.committedAfterTimeout(reply, at) != tc.want {
				t.Fatal("incorrect post-commit timeout classification")
			}
			if l.committedAfterTimeout(nil, at) || l.committedAfterTimeout(&mgmProto.ExtendAuthSessionResponse{SessionExpiresAt: reply.SessionExpiresAt}, at) {
				t.Fatal("invalid approval accepted")
			}
			if l.authorize(reply.SessionExpiresAt, reply.PolicyExpiresAt, true, at) {
				t.Fatal("revived old map")
			}
		})
	}
}

func TestPeerLeaseProofRefusalStopsReconnect(t *testing.T) {
	for _, code := range []codes.Code{codes.Unauthenticated, codes.PermissionDenied, codes.Unavailable, codes.DeadlineExceeded, codes.Aborted, codes.Canceled} {
		err := fmt.Errorf("login: %w", gstatus.Error(code, "peer authorization required"))
		want := code == codes.Unauthenticated || code == codes.PermissionDenied
		if requiresPeerLogin(err) != want {
			t.Errorf("unexpected login decision for %s", code)
		}
	}
}
