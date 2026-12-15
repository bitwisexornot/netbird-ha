// peer_lease.go|client/internal/peer_lease.go|rev 2.0.0
package internal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/netbirdio/netbird/client/internal/leaseguard"
	"github.com/netbirdio/netbird/shared/management/endpoint"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

// Both clocks must remain eligible. The monotonic component of time.Now does
// not advance on Linux suspend, so use the suspend-aware kernel clock too.
type peerLease struct {
	mu                    sync.Mutex
	wall, elapsed         time.Time
	policy                time.Time
	bootExpiry, bootStart time.Duration
	wallStart             time.Time
	expired, ready        bool
	wake                  chan struct{}
	gate                  *leaseguard.Gate
	revision              policyRevision
	direct                bool
	local                 string
	hosts                 []endpoint.Host
	epoch, cursor         uint64
}

func newPeerLease() *peerLease { return &peerLease{wake: make(chan struct{}, 1)} }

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

func (l *peerLease) remainingAt(now time.Time, boot time.Duration) time.Duration {
	if l.expired || l.wall.IsZero() {
		return 0
	}
	// Strip Go's monotonic field before comparing wall and suspend-aware
	// intervals. Refuse rollback, reboot, or a material clock discontinuity.
	wallDelta := now.Round(0).Sub(l.wallStart)
	bootDelta := boot - l.bootStart
	if bootDelta < 0 || wallDelta < 0 || (wallDelta-bootDelta).Abs() > time.Second {
		return 0
	}
	return max(0, min(l.effective().Sub(now.Round(0)), l.elapsed.Sub(now), l.bootExpiry-boot))
}

func (l *peerLease) update(ts *timestamppb.Timestamp, renew bool, now time.Time) bool {
	return l.authorize(ts, 0, renew, now)
}

// Only interactive renewal can increase the underlying login deadline. A
// verified Sync may replace the shorter online horizon of an unexpired lease.
func (l *peerLease) authorize(ts *timestamppb.Timestamp, policy int64, renew bool, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	boot, err := leaseguard.Clock()
	if err != nil || l.expired || !l.wall.IsZero() && l.remainingAt(now, boot) <= 0 {
		return l.expireLocked()
	}
	previous := l.effective()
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
		delta := bound.Sub(now.Round(0))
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
	if unsupported || l.gate != nil {
		return errors.New("online policy requires a kernel-enforced tunnel")
	}
	g, err := leaseguard.New(name)
	if err != nil {
		return err
	}
	l.gate = g
	return nil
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
	if l.expired || l.gate == nil || !l.revision.accept(nm) || l.ready && l.gate.Suspend() != nil {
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
	if (frame != nil) != l.direct {
		return l.expireLocked()
	}
	if l.policy.IsZero() {
		return !l.direct
	}
	if l.gate == nil {
		return l.expireLocked()
	}
	l.ready = l.ready || mapApplied
	boot, err := leaseguard.Clock()
	remaining := l.remainingAt(time.Now(), boot)
	if err != nil || remaining <= 0 {
		return l.expireLocked()
	}
	if l.direct {
		peers, ok := l.directPeers(frame)
		if !ok || !l.ready || l.gate.AllowPeers(l.effective(), remaining, l.local, peers) != nil {
			return l.expireLocked()
		}
		l.epoch, l.cursor = frame.Epoch, frame.Cursor
		return true
	}
	if l.ready && l.gate.Allow(l.effective(), remaining) != nil {
		return l.expireLocked()
	}
	return true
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
	boot, err := leaseguard.Clock()
	d := l.remainingAt(now, boot)
	if err != nil || d <= 0 {
		l.expireLocked()
		return 0
	}
	return d
}

func (l *peerLease) watch(ctx context.Context, cancel context.CancelFunc) {
	for {
		d := l.remaining(time.Now())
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
