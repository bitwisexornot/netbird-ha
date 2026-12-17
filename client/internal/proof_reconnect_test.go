// proof_reconnect_test.go|client/internal/proof_reconnect_test.go|rev 4.2.0
package internal

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cenkalti/backoff/v4"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bitwisexornot/netbranch/client/internal/leaseguard"
)

func reconnectFixture(start time.Time, boot time.Duration, direct bool) *peerLease {
	return &peerLease{wall: start.Add(60 * time.Second).Round(0), policy: start.Add(8 * time.Second).Round(0), policyTimedOut: true, expired: true,
		direct: direct, browser: !direct, wallStart: start.Round(0), bootStart: boot, bootSeen: boot + 8*time.Second}
}

func TestNativeProofReconnectOutageBudget(t *testing.T) {
	start, boot := time.Now(), 20*time.Second
	l := reconnectFixture(start, boot, true)
	w := l.proofReconnectWindowAt(start.Add(8*time.Second), boot+8*time.Second)
	if w == nil || !w.direct {
		t.Fatal("genuine native policy timeout lost existing proof")
	}
	original := *w
	// More than three temporary failures must remain retryable. Neither the
	// response classification nor a proof attempt can extend the old budget.
	for i := 0; i < 7; i++ {
		delta := time.Duration(8+3*i) * time.Second
		if !w.attemptAt(start.Add(delta), boot+delta) || requiresPeerLogin(status.Error(codes.Unavailable, "temporary reader outage")) {
			t.Fatalf("temporary failure %d caused fresh human login", i+1)
		}
		if w.until != original.until || w.elapsed != original.elapsed || w.bootUntil != original.bootUntil {
			t.Fatal("proof retry moved a signed or local deadline")
		}
	}
	if w.remainingAt(start.Add(30*time.Second), boot+30*time.Second) <= 0 {
		t.Fatal("fresh proof recovery after prolonged outage refused before old deadline")
	}
	// The exact signed expiry remains terminal even after multiple retries.
	if w.attemptAt(start.Add(60*time.Second), boot+60*time.Second) {
		t.Fatal("attempted proof after original expiry")
	}
	for _, code := range []codes.Code{codes.PermissionDenied, codes.Unauthenticated} {
		if !requiresPeerLogin(status.Error(code, "terminal peer generation")) {
			t.Fatal("terminal authority incorrectly became temporary recovery")
		}
	}
	l.policyTimedOut = false
	if l.proofReconnectWindowAt(start.Add(8*time.Second), boot+8*time.Second) != nil {
		t.Fatal("explicit terminal lease reopened")
	}
}

func TestNativeProofInstallationWindow(t *testing.T) {
	start, boot := time.Now(), 10*time.Second
	now := start.Add(8*time.Second - 100*time.Millisecond)
	for _, test := range []struct {
		name string
		err  error
		ttl  time.Duration
		want bool
	}{
		{"early kernel cutoff", leaseguard.ErrPolicyWindow, time.Minute, true},
		{"gate failure", errors.New("unavailable"), time.Minute, false},
		{"human expired", leaseguard.ErrPolicyWindow, 7 * time.Second, false},
		{"equal cutoffs", leaseguard.ErrPolicyWindow, 8 * time.Second, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newPeerLease()
			l.direct = true
			l.wallStart, l.bootStart = start.Round(0), boot
			l.wall, l.policy = start.Add(test.ttl).Round(0), start.Add(8*time.Second).Round(0)
			if l.failDirectPublication(test.err) || !l.expired || l.epoch != 0 || l.cursor != 0 {
				t.Fatal("failed installation advanced state")
			}
			w := l.proofReconnectWindowAt(now, boot+now.Sub(start))
			if (w != nil) != test.want || w != nil && (!w.direct || !w.until.Equal(l.wall)) {
				t.Fatal("incorrect retry path")
			}
			if l.proofReconnectWindowAt(l.wall, boot+test.ttl) != nil {
				t.Fatal("retry exceeded original human deadline")
			}
		})
	}
}

func TestProofReconnectClockAndCancellation(t *testing.T) {
	start, boot := time.Now(), 20*time.Second
	newWindow := func() *proofReconnectWindow {
		return reconnectFixture(start, boot, true).proofReconnectWindowAt(start.Add(8*time.Second), boot+8*time.Second)
	}
	t.Run("suspend-and-rollback", func(t *testing.T) {
		w := newWindow()
		if w.attemptAt(start.Add(20*time.Second), boot+61*time.Second) {
			t.Fatal("suspend hidden by wall rollback extended proof recovery")
		}
	})
	t.Run("boot-regression", func(t *testing.T) {
		w := newWindow()
		if w.attemptAt(start.Add(9*time.Second), boot+7*time.Second) {
			t.Fatal("backward suspend-aware clock accepted")
		}
	})
	t.Run("forward-step-does-not-return-budget", func(t *testing.T) {
		w := newWindow()
		before := w.remainingAt(start.Add(10*time.Second), boot+10*time.Second)
		after := w.remainingAt(start.Add(13*time.Second), boot+11*time.Second)
		if before <= 0 || after <= 0 || after >= before {
			t.Fatal("small forward correction returned time or expired needlessly")
		}
		if w.remainingAt(start.Add(12*time.Second), boot+12*time.Second) > 0 {
			t.Fatal("rollback hid prior forward high-water")
		}
	})
	t.Run("canceled-between-retries", func(t *testing.T) {
		w := newWindow()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		attempts := 0
		err := backoff.Retry(func() error {
			if ctx.Err() != nil {
				return backoff.Permanent(ctx.Err())
			}
			delta := time.Duration(8+attempts) * time.Second
			if !w.attemptAt(start.Add(delta), boot+delta) {
				return backoff.Permanent(errors.New("unexpected premature cutoff"))
			}
			attempts++
			if attempts == 5 {
				cancel()
			}
			return status.Error(codes.Unavailable, "temporary")
		}, backoff.WithContext(&backoff.ZeroBackOff{}, ctx))
		if !errors.Is(err, context.Canceled) || attempts != 5 {
			t.Fatalf("cancellation did not stop proof-only retry: attempts=%d error=%v", attempts, err)
		}
	})
	t.Run("browser-unchanged", func(t *testing.T) {
		w := reconnectFixture(start, boot, false).proofReconnectWindowAt(start.Add(8*time.Second), boot+8*time.Second)
		for i := 0; i < 3; i++ {
			if !w.attemptAt(start.Add(10*time.Second), boot+10*time.Second) {
				t.Fatal("existing bounded browser attempts changed")
			}
		}
		if w.attemptAt(start.Add(10*time.Second), boot+10*time.Second) {
			t.Fatal("browser retry scope broadened")
		}
	})
}
