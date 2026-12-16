// peer_startup_linux_test.go|client/internal/peer_startup_linux_test.go|rev 4.1.0
//go:build linux && !android

package internal

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	mgmProto "github.com/bitwisexornot/netbranch/shared/management/proto"
)

func TestPeerLeaseInitialSync(t *testing.T) {
	now := time.Now()
	fresh := func() *peerLease {
		l := newPeerLease()
		l.direct = true
		if !l.authorize(timestamppb.New(now.Add(time.Minute)), now.Add(3*time.Second).Unix(), true, now) || !l.armInitialSync(now, l.bootStart) {
			t.Fatal("initial closed interval unavailable")
		}
		return l
	}
	l := fresh()
	if l.ready || l.effective().After(now.Add(3*time.Second)) || l.remainingAt(now.Add(4*time.Second), l.bootStart+4*time.Second) <= 0 {
		t.Fatal("waiting changed the authorized horizon")
	}
	if l.publish(false, &mgmProto.EndpointFrame{}) || l.publish(true, &mgmProto.EndpointFrame{}) {
		t.Fatal("published during closed startup")
	}
	l = fresh()
	if l.armInitialSync(now, l.bootStart) || l.remainingAt(now.Add(31*time.Second), l.bootStart+31*time.Second) > 0 {
		t.Fatal("startup can be replayed or extended")
	}
	l = fresh()
	if l.authorize(nil, 0, false, now) {
		t.Fatal("accepted missing horizon")
	}
	l = fresh()
	if !l.authorize(nil, now.Add(8*time.Second).Unix(), false, now) || !l.initialSyncUntil.IsZero() || l.remainingAt(now.Add(9*time.Second), l.bootStart+9*time.Second) > 0 {
		t.Fatal("fresh horizon did not take precedence")
	}
	l = fresh()
	if l.authorize(timestamppb.New(now.Add(time.Hour)), now.Add(10*time.Second).Unix(), true, now) {
		t.Fatal("renewed during startup")
	}
}

// Model a slow kernel policy publication. Its lock hold must consume real
// budget without causing a false rollback or resurrecting an expired lease.
func TestPeerLeaseContendedClockRead(t *testing.T) {
	for _, renew := range []bool{false, true} {
		l := newPeerLease()
		deadline := time.Now().Add(12 * time.Second)
		if !l.authorizeNow(timestamppb.New(deadline), 0, true) {
			t.Fatal("initial admission failed")
		}
		expired := newPeerLease()
		if !expired.authorizeNow(timestamppb.New(time.Now().Add(750*time.Millisecond)), 0, true) {
			t.Fatal("short admission failed")
		}
		l.mu.Lock()
		expired.mu.Lock()
		started := make(chan struct{}, 2)
		remaining := make(chan time.Duration, 1)
		late := make(chan bool, 1)
		go func() {
			started <- struct{}{}
			if renew && !l.authorizeNow(nil, 0, false) {
				remaining <- 0
				return
			}
			remaining <- l.remainingNow()
		}()
		go func() {
			started <- struct{}{}
			late <- expired.authorizeNow(timestamppb.New(time.Now().Add(time.Minute)), 0, true)
		}()
		<-started
		<-started
		time.Sleep(clockSampleTolerance + 250*time.Millisecond)
		l.mu.Unlock()
		expired.mu.Unlock()
		if d := <-remaining; d <= 0 || d > 11*time.Second {
			t.Fatalf("invalid budget after contention: %s", d)
		}
		if <-late {
			t.Fatal("renewed a lease expired under contention")
		}
	}
}
