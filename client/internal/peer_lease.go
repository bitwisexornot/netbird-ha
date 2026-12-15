// peer_lease.go | client/internal/peer_lease.go | rev 1.0.0
package internal

import (
	"context"
	"google.golang.org/protobuf/types/known/timestamppb"
	"sync"
	"time"
)

// A peer lease controls the engine itself, independently of optional GUI
// warning timers and connectivity to Management. A sync may shorten a lease.
// Only a confirmed renewal may advance it.
type peerLease struct {
	mu            sync.Mutex
	wall, elapsed time.Time
	expired       bool
	wake          chan struct{}
}

func newPeerLease() *peerLease { return &peerLease{wake: make(chan struct{}, 1)} }
func (l *peerLease) update(ts *timestamppb.Timestamp, renew bool, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.expired || !l.wall.IsZero() && (!now.Before(l.wall) || !now.Before(l.elapsed)) {
		l.expired = true
		return false
	}
	if ts == nil && !renew {
		return true
	}
	if !ts.IsValid() || !ts.AsTime().After(now) || ts.AsTime().Sub(now) > time.Hour {
		l.expired = true
		return false
	}
	deadline := ts.AsTime()
	if l.wall.IsZero() || renew || deadline.Before(l.wall) {
		l.wall = deadline
		l.elapsed = now.Add(deadline.Sub(now))
		select {
		case l.wake <- struct{}{}:
		default:
		}
	}
	return true
}
func (l *peerLease) remaining(now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	d := min(l.wall.Sub(now), l.elapsed.Sub(now))
	if l.expired || d <= 0 {
		l.expired = true
		return 0
	}
	return d
}
func (l *peerLease) watch(ctx context.Context, cancel context.CancelFunc) {
	for {
		// Re-evaluate wall time after suspend even when monotonic time paused.
		d := l.remaining(time.Now())
		if d <= 0 {
			cancel()
			return
		}
		timer := time.NewTimer(min(d, time.Second))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-l.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}
