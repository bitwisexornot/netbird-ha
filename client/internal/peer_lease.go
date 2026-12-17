// peer_lease.go|client/internal/peer_lease.go|rev 4.2.0
package internal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"runtime"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bitwisexornot/netbranch/client/internal/leaseguard"
	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	mgmProto "github.com/bitwisexornot/netbranch/shared/management/proto"
)

// Both clocks must remain eligible. The monotonic component of time.Now does
// not advance on Linux suspend, so use the suspend-aware kernel clock too.
type peerLease struct {
	mu                    sync.Mutex
	wall, elapsed         time.Time
	policy                time.Time
	bootExpiry, bootStart time.Duration
	wallStart             time.Time
	bootSeen, forwardSeen time.Duration
	expired, ready        bool
	policyTimedOut        bool
	initialSyncUntil      time.Time
	// An authenticated temporary browser peer has a bounded in-memory
	// session. No kernel endpoint policy may be selected for this peer.
	browser       bool
	confirmed     chan struct{}
	confirmedOnce sync.Once
	wake          chan struct{}
	gate          *leaseguard.Gate
	revision      policyRevision
	direct        bool
	local         string
	hosts         []endpoint.Host
	epoch, cursor uint64
}

func newPeerLease() *peerLease {
	return &peerLease{wake: make(chan struct{}, 1), confirmed: make(chan struct{})}
}

func (l *peerLease) confirmInstallation() {
	l.confirmedOnce.Do(func() { close(l.confirmed) })
}

// The writer did not confirm the exact installed frame. Close the current
// packet gate immediately; a new Sync must install a current full map again.
// A temporary readback race can reconnect before the old signed deadline;
// malformed or explicitly refused receipts terminate the lease locally.
func (l *peerLease) interruptInstallation(retryable bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !retryable {
		l.policyTimedOut = false
		return l.expireLocked()
	}
	if l.expired || !l.direct || l.gate == nil {
		return l.expireLocked()
	}
	now, boot, err := leaseClocks(time.Time{})
	if err != nil || l.remainingAt(now, boot) <= 0 || l.gate.Suspend() != nil {
		return l.expireLocked()
	}
	l.ready = false
	return true
}

// A connected Signal channel alone cannot make an uninstalled map usable.
func (l *peerLease) waitForInstallation(ctx context.Context) bool {
	if l.direct {
		select {
		case <-ctx.Done():
			return false
		case <-l.confirmed:
		}
	}
	return ctx.Err() == nil && l.remainingNow() > 0
}

// A policy timeout tears down the whole engine. It may justify a new
// proof-only login but cannot reactivate any previous key, map or timer.
func (l *peerLease) retryDeadline(now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.policyTimedOut && now.Before(l.wall) {
		return l.wall
	}
	return time.Time{}
}

// A successful encrypted extension may arrive after the installed map's
// horizon. The durable approval can support a new login but never the old map.
func (l *peerLease) committedAfterTimeout(reply *mgmProto.ExtendAuthSessionResponse, now time.Time) bool {
	end := reply.GetSessionExpiresAt()
	return !l.retryDeadline(now).IsZero() && end.IsValid() && end.AsTime().After(now) &&
		end.AsTime().Sub(now) <= time.Hour && reply.GetPolicyExpiresAt() > now.Unix() && reply.GetPolicyExpiresAt() <= end.GetSeconds()
}

func (l *peerLease) effective() time.Time {
	if !l.policy.IsZero() && l.policy.Before(l.wall) {
		return l.policy
	}
	return l.wall
}

func (l *peerLease) expireLocked() bool {
	l.expired = true
	if l.gate != nil {
		_ = l.gate.Close()
		l.gate = nil
	}
	select {
	case l.wake <- struct{}{}:
	default:
	}
	return false
}

// Permit modest forward synchronization while treating a larger step or
// a reversal as an unsafe discontinuity. Take a high-water mark so even a
// subsecond backward slew cannot return time to the authorization budget.
const maxForwardCorrection = 5 * time.Second
const clockSampleTolerance = time.Second

func (l *peerLease) budgetNow(now time.Time, boot time.Duration) time.Time {
	return now.Round(0).Add(max(0, l.forwardSeen-(now.Round(0).Sub(l.wallStart)-(boot-l.bootStart))))
}

func (l *peerLease) remainingAt(now time.Time, boot time.Duration) time.Duration {
	if l.expired || l.wall.IsZero() {
		return 0
	}
	// Strip Go's monotonic field before comparing wall and suspend-aware
	// intervals. Refuse rollback, reboot, or a material clock discontinuity.
	wallDelta := now.Round(0).Sub(l.wallStart)
	bootDelta := boot - l.bootStart
	skew := wallDelta - bootDelta
	if bootDelta < 0 || boot < l.bootSeen || wallDelta < 0 || skew > maxForwardCorrection || skew < l.forwardSeen-clockSampleTolerance {
		return 0
	}
	l.bootSeen = boot
	l.forwardSeen = max(l.forwardSeen, skew)
	bound := l.effective()
	if !l.initialSyncUntil.IsZero() {
		bound = l.initialSyncUntil
	}
	left := max(0, min(bound.Sub(l.budgetNow(now, boot)), l.elapsed.Sub(now), l.bootExpiry-boot))
	if t := now.Add(left); t.Before(l.elapsed) {
		l.elapsed = t
	}
	// Any one of the three budgets can run out first. Only classify a
	// timeout after the clock checks, never on explicit closure or rollback.
	if left == 0 && !l.policy.IsZero() && l.policy.Before(l.wall) && l.budgetNow(now, boot).Before(l.wall) {
		l.policyTimedOut = true
	}
	l.bootExpiry = min(l.bootExpiry, boot+left)
	return left
}

func (l *peerLease) update(ts *timestamppb.Timestamp, renew bool, now time.Time) bool {
	return l.authorize(ts, 0, renew, now)
}

// Never sample wall time before waiting for the lease lock. A slow kernel
// publication would otherwise look like a clock rollback against a later
// suspend-aware reading. Tests can supply an explicit wall clock.
func leaseClocks(now time.Time) (time.Time, time.Duration, error) {
	boot, err := leaseguard.Clock()
	if now.IsZero() {
		now = time.Now()
	}
	return now, boot, err
}

func (l *peerLease) authorizeNow(ts *timestamppb.Timestamp, policy int64, renew bool) bool {
	return l.authorize(ts, policy, renew, time.Time{})
}

func (l *peerLease) remainingNow() time.Duration {
	return l.remaining(time.Time{})
}

// authorizeSync samples the clocks after both engine and lease lock waits.
// If an incoming direct frame expired in the queue, return it to the stream
// for the same full validation as a frame already late on receipt. Neither
// consume the initial drop-only window nor change any of the prior cutoffs.
func (l *peerLease) authorizeSync(update *mgmProto.SyncResponse) (authorized, queuedExpiry bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, boot, err := leaseClocks(time.Time{})
	if err != nil {
		return l.expireLocked(), false
	}
	ts, policy := update.GetSessionExpiresAt(), update.GetPolicyExpiresAt()
	f := update.GetEndpoint()
	if l.direct && !l.browser && l.gate != nil && !l.policy.IsZero() &&
		f != nil && policy > 0 && f.Deadline == policy && policy <= now.Unix() &&
		ts.IsValid() && !ts.AsTime().Before(l.wall) && l.remainingAt(now, boot) > 0 {
		// A live previous map may still be installed. Close it before doing
		// any potentially expensive revalidation. No failed suspend can retry.
		if l.ready && l.gate.Suspend() != nil {
			return l.expireLocked(), false
		}
		l.ready = false
		return false, true
	}
	return l.authorizeLocked(ts, policy, false, now, boot), false
}

// Only interactive renewal can increase the underlying login deadline. A
// verified Sync may replace the shorter online horizon of an unexpired lease.
func (l *peerLease) authorize(ts *timestamppb.Timestamp, policy int64, renew bool, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, boot, err := leaseClocks(now)
	if err != nil {
		return l.expireLocked()
	}
	return l.authorizeLocked(ts, policy, renew, now, boot)
}

// Caller holds mu and sampled both clocks under the same lock.
func (l *peerLease) authorizeLocked(ts *timestamppb.Timestamp, policy int64, renew bool, now time.Time, boot time.Duration) bool {
	if l.expired || !l.wall.IsZero() && l.remainingAt(now, boot) <= 0 {
		return l.expireLocked()
	}
	if l.browser && (runtime.GOOS != "js" || runtime.GOARCH != "wasm" || policy <= 0 || l.direct || (renew && !l.wall.IsZero())) {
		return l.expireLocked()
	}
	previous := l.effective()
	if !l.initialSyncUntil.IsZero() {
		if renew || policy <= 0 || !l.direct || l.ready || l.revision.seen {
			return l.expireLocked()
		}
		previous = l.initialSyncUntil
		l.initialSyncUntil = time.Time{}
	}
	// An extension (including recovery from a lost response) can renew the
	// human lease but does not attest the installed network map. Only a Sync
	// from the current writer may increase the online horizon.
	if renew && !l.policy.IsZero() {
		policy = min(policy, previous.Unix())
	}
	if ts != nil || renew {
		if !ts.IsValid() || !ts.AsTime().After(now) || ts.AsTime().Sub(now) > time.Hour {
			return l.expireLocked()
		}
		if l.wall.IsZero() || renew || ts.AsTime().Before(l.wall) {
			l.wall = ts.AsTime()
		}
	}
	if l.wall.IsZero() || policy < 0 || policy == 0 && !l.policy.IsZero() {
		return l.expireLocked()
	}
	if policy != 0 {
		// A running legacy connection may not enter an online generation
		// without a fresh login and a closed OS gate.
		if !previous.IsZero() && l.policy.IsZero() {
			return l.expireLocked()
		}
		l.policy = time.Unix(policy, 0)
		if !now.Before(l.policy) {
			return l.expireLocked()
		}
	}
	if previous.IsZero() {
		l.bootStart = boot
		l.wallStart = now.Round(0)
	}
	bound := l.effective()
	if !bound.Equal(previous) {
		delta := bound.Sub(l.budgetNow(now, boot))
		if delta <= 0 {
			return l.expireLocked()
		}
		l.elapsed = now.Add(delta)
		l.bootExpiry = boot + delta
		if l.gate != nil && l.ready && bound.Before(previous) {
			if l.direct {
				if l.gate.Suspend() != nil {
					return l.expireLocked()
				}
			} else if l.gate.Allow(bound, delta) != nil {
				return l.expireLocked()
			}
		}
		select {
		case l.wake <- struct{}{}:
		default:
		}
	}
	return true
}

func (l *peerLease) openGuard(name string, unsupported bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.expired {
		return errors.New("peer authorization expired")
	}
	if l.policy.IsZero() {
		return nil
	}
	if l.browser && runtime.GOOS == "js" && runtime.GOARCH == "wasm" && !l.direct {
		// No host interface exists. Destination peers enforce authorization
		// independently of this page's earlier-of-session-and-stream timer.
		return nil
	}
	if unsupported || l.gate != nil {
		return errors.New("online policy requires a kernel-enforced tunnel")
	}
	g, err := leaseguard.New(name)
	if err != nil {
		return err
	}
	l.gate = g
	if l.direct {
		boot, e := leaseguard.Clock()
		if e != nil || !l.armInitialSync(time.Now(), boot) {
			l.expireLocked()
			return errors.New("no current authority for initial endpoint sync")
		}
	}
	return nil
}

// armInitialSync bounds only the time to fetch the first map while the new
// kernel gate denies every packet. A slow interface startup can consume the
// login checkpoint. No policy can be installed from it. The first Sync must
// supply a fresh horizon, map and endpoint frame before any peer is admitted.
// Caller holds mu and has just installed a new drop-only gate.
func (l *peerLease) armInitialSync(now time.Time, boot time.Duration) bool {
	if !l.direct || l.browser || l.ready || l.revision.seen || !l.initialSyncUntil.IsZero() || l.remainingAt(now, boot) <= 0 {
		return false
	}
	current := l.budgetNow(now, boot)
	delta := min(30*time.Second, l.wall.Sub(current))
	if delta <= 0 {
		return false
	}
	l.initialSyncUntil = current.Add(delta)
	l.elapsed = now.Add(delta)
	l.bootExpiry = boot + delta
	return true
}

// A revision can be retransmitted but cannot name different bytes. No
// policy is restored from disk: every process starts closed and receives its
// first map over a new authenticated Management stream.
type policyRevision struct {
	serial uint64
	digest [32]byte
	seen   bool
}

func (r *policyRevision) accept(nm *mgmProto.NetworkMap) bool {
	if nm == nil || r.seen && nm.GetSerial() < r.serial {
		return false
	}
	// Both rule sets must be explicit. An omitted empty marker selects
	// legacy permissive filtering, which a managed tunnel must never use.
	if nm.GetFirewallRulesIsEmpty() != (len(nm.GetFirewallRules()) == 0) ||
		nm.GetRoutesFirewallRulesIsEmpty() != (len(nm.GetRoutesFirewallRules()) == 0) {
		return false
	}
	body, err := (proto.MarshalOptions{Deterministic: true}).Marshal(nm)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(body)
	if r.seen && r.serial == nm.GetSerial() && r.digest != digest {
		return false
	}
	*r = policyRevision{seen: true, serial: nm.GetSerial(), digest: digest}
	return true
}

func (l *peerLease) beginMap(nm *mgmProto.NetworkMap) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.expired || !l.initialSyncUntil.IsZero() || !l.revision.accept(nm) || !l.browser && (l.gate == nil || l.ready && l.gate.Suspend() != nil) {
		return l.expireLocked()
	}
	if l.direct {
		hosts, digest, e := endpoint.Snapshot(nm, l.local)
		if e != nil || !bytes.Equal(digest, l.revision.digest[:]) {
			return l.expireLocked()
		}
		l.hosts = hosts
	}
	l.ready = false
	return true
}

func (l *peerLease) managed() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.policy.IsZero()
}

// Never open an empty client on a heartbeat. Refresh only an already applied
// map or after a new authenticated map has been installed successfully.
func (l *peerLease) publish(mapApplied bool, frame *mgmProto.EndpointFrame) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.expired {
		return false
	}
	if !l.initialSyncUntil.IsZero() || (frame != nil) != l.direct {
		return l.expireLocked()
	}
	if l.policy.IsZero() {
		return !l.direct
	}
	if !l.browser && l.gate == nil {
		return l.expireLocked()
	}
	l.ready = l.ready || mapApplied
	boot, err := leaseguard.Clock()
	remaining := l.remainingAt(time.Now(), boot)
	if err != nil || remaining <= 0 {
		return l.expireLocked()
	}
	if l.browser {
		return !l.direct && frame == nil && l.gate == nil
	}
	if l.direct {
		peers, ok := l.directPeers(frame)
		if !ok || !l.ready {
			return l.expireLocked()
		}
		if err := l.gate.AllowPeers(l.effective(), remaining, l.local, peers); err != nil {
			return l.failDirectPublication(err)
		}
		l.epoch, l.cursor = frame.Epoch, frame.Cursor
		return true
	}
	if l.ready && l.gate.Allow(l.effective(), remaining) != nil {
		return l.expireLocked()
	}
	return true
}

// Caller holds mu. Only a verified, suspended map whose short kernel
// cutoff elapsed can enter the existing bounded proof recovery path.
func (l *peerLease) failDirectPublication(err error) bool {
	l.policyTimedOut = err == leaseguard.ErrPolicyWindow && l.direct && !l.browser &&
		!l.policy.IsZero() && l.policy.Before(l.wall)
	return l.expireLocked()
}

func (l *peerLease) directPeers(frame *mgmProto.EndpointFrame) ([]leaseguard.Peer, bool) {
	if frame == nil || !l.revision.seen || frame.Recipient != l.local || frame.Deadline != l.policy.Unix() ||
		frame.Serial != l.revision.serial || !bytes.Equal(frame.MapDigest, l.revision.digest[:]) ||
		frame.Epoch == 0 || frame.Cursor == 0 || frame.Epoch < l.epoch || frame.Cursor < l.cursor ||
		len(frame.Grants) != len(l.hosts) {
		return nil, false
	}
	peers := make([]leaseguard.Peer, 0, len(l.hosts))
	for i, h := range l.hosts {
		grant := frame.Grants[i]
		if grant == nil || grant.PeerKey != h.Key || grant.Expires < 0 || grant.Expires > frame.Deadline || len(grant.ProtoReflect().GetUnknown()) != 0 {
			return nil, false
		}
		peer := leaseguard.Peer{Key: h.Key, Addresses: h.Addresses}
		if grant.Expires > 0 {
			peer.Until = time.Unix(grant.Expires, 0)
		}
		peers = append(peers, peer)
	}
	return peers, true
}

func (l *peerLease) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expireLocked()
}

func (l *peerLease) remaining(now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, boot, err := leaseClocks(now)
	var d time.Duration
	if err == nil {
		d = l.remainingAt(now, boot)
	}
	if d <= 0 {
		l.expireLocked()
		return 0
	}
	return d
}

func (l *peerLease) watch(ctx context.Context, cancel context.CancelFunc) {
	for {
		d := l.remainingNow()
		if d <= 0 {
			cancel()
			return
		}
		timer := time.NewTimer(min(d, 250*time.Millisecond))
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
