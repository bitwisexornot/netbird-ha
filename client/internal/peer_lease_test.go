// peer_lease_test.go | client/internal/peer_lease_test.go | rev 1.0.0
package internal

import (
	"context"
	"google.golang.org/protobuf/types/known/timestamppb"
	"testing"
	"time"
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
	if !l.update(ts(20*time.Second), true, now) || !l.update(ts(time.Minute), false, now) || l.remaining(now) != 20*time.Second {
		t.Fatal("sync extended the peer lease")
	}
	if !l.update(ts(time.Minute), true, now) || l.remaining(now) != time.Minute {
		t.Fatal("explicit renewal failed")
	}
	if !l.update(ts(15*time.Second), false, now) || l.remaining(now) != 15*time.Second {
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
