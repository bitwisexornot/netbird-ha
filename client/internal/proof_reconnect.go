// proof_reconnect.go|client/internal/proof_reconnect.go|rev 4.2.0
package internal

import "time"

// A native peer may present its existing proof after a temporary online
// policy timeout. This window cannot authorize traffic, extend a lease or
// request another human credential. Retain the original clock observations
// across attempts rather than starting a new budget on every reconnect.
type proofReconnectWindow struct {
	until, elapsed, wallStart      time.Time
	bootUntil, bootStart, bootSeen time.Duration
	forwardSeen                    time.Duration
	direct                         bool
	browserAttempts                int
}

func (l *peerLease) newProofReconnectWindow() *proofReconnectWindow {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, boot, err := leaseClocks(time.Time{})
	if err != nil {
		return nil
	}
	return l.proofReconnectWindowAt(now, boot)
}

// Caller holds the lease mutex. A terminal denial never sets policyTimedOut.
func (l *peerLease) proofReconnectWindowAt(now time.Time, boot time.Duration) *proofReconnectWindow {
	if !l.policyTimedOut || !now.Before(l.wall) {
		return nil
	}
	w := &proofReconnectWindow{
		until: l.wall, direct: l.direct && !l.browser,
		wallStart: l.wallStart, bootStart: l.bootStart,
		bootSeen: l.bootSeen, forwardSeen: l.forwardSeen,
		browserAttempts: 3, // Do not broaden temporary browser login behavior.
	}
	if !w.direct {
		return w
	}
	if !w.observeClock(now, boot) {
		return nil
	}
	left := w.until.Sub(w.budgetNow(now, boot))
	if left <= 0 {
		return nil
	}
	w.elapsed = now.Add(left)
	w.bootUntil = boot + left
	return w
}

func (w *proofReconnectWindow) observeClock(now time.Time, boot time.Duration) bool {
	wallDelta := now.Round(0).Sub(w.wallStart)
	bootDelta := boot - w.bootStart
	skew := wallDelta - bootDelta
	if bootDelta < 0 || boot < w.bootSeen || wallDelta < 0 || skew > maxForwardCorrection || skew < w.forwardSeen-clockSampleTolerance {
		return false
	}
	w.bootSeen = boot
	w.forwardSeen = max(w.forwardSeen, skew)
	return true
}

func (w *proofReconnectWindow) budgetNow(now time.Time, boot time.Duration) time.Time {
	return now.Round(0).Add(max(0, w.forwardSeen-(now.Round(0).Sub(w.wallStart)-(boot-w.bootStart))))
}

func (w *proofReconnectWindow) remainingAt(now time.Time, boot time.Duration) time.Duration {
	if !now.Before(w.until) {
		return 0
	}
	if !w.direct {
		return w.until.Sub(now)
	}
	if !w.observeClock(now, boot) {
		return 0
	}
	return max(0, min(w.until.Sub(w.budgetNow(now, boot)), w.elapsed.Sub(now), w.bootUntil-boot))
}

func (w *proofReconnectWindow) attemptAt(now time.Time, boot time.Duration) bool {
	if w.remainingAt(now, boot) <= 0 {
		return false
	}
	if !w.direct {
		if w.browserAttempts == 0 {
			return false
		}
		w.browserAttempts--
	}
	return true
}

func (w *proofReconnectWindow) permit(attempt bool) bool {
	now, boot, err := leaseClocks(time.Time{})
	if err != nil {
		return false
	}
	if attempt {
		return w.attemptAt(now, boot)
	}
	return w.remainingAt(now, boot) > 0
}

// A fresh proof response may shorten, but cannot extend, the original
// outage budget while the new kernel gate and full map are being installed.
func (w *proofReconnectWindow) cutoffNow() time.Time {
	now, boot, err := leaseClocks(time.Time{})
	if err != nil {
		return time.Time{}
	}
	remaining := w.remainingAt(now, boot)
	if remaining <= 0 {
		return time.Time{}
	}
	return now.Add(remaining).Round(0)
}
