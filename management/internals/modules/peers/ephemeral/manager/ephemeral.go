package manager

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/bitwisexornot/netbranch/management/internals/modules/peers"
	"github.com/bitwisexornot/netbranch/management/internals/modules/peers/ephemeral"
	"github.com/bitwisexornot/netbranch/management/server/activity"
	nbpeer "github.com/bitwisexornot/netbranch/management/server/peer"
	"github.com/bitwisexornot/netbranch/management/server/telemetry"

	"github.com/bitwisexornot/netbranch/management/server/store"
)

const (
	// cleanupWindow is the time window to wait after nearest peer deadline to start the cleanup procedure.
	cleanupWindow  = 1 * time.Minute
	cleanupTimeout = 20 * time.Second
	reconcileLimit = 256
)

var (
	timeNow = time.Now
)

type ephemeralPeer struct {
	id        string
	accountID string
	deadline  time.Time
	next      *ephemeralPeer
}

// todo: consider to remove peer from ephemeral list when the peer has been deleted via API. If we do not do it
// in worst case we will get invalid error message in this manager.

// EphemeralManager keep a list of ephemeral peers. After EphemeralLifeTime inactivity the peer will be deleted
// automatically. Inactivity means the peer disconnected from the Management server.
type EphemeralManager struct {
	store        store.Store
	peersManager peers.Manager

	headPeer       *ephemeralPeer
	tailPeer       *ephemeralPeer
	peersLock      sync.Mutex
	timer          *time.Timer
	reconcileTimer *time.Timer
	reconcileAfter string
	started        bool
	stopped        bool
	lifecycle      context.Context
	cancel         context.CancelFunc
	workers        sync.WaitGroup

	lifeTime      time.Duration
	cleanupWindow time.Duration

	// metrics is nil-safe; methods on telemetry.EphemeralPeersMetrics
	// no-op when the receiver is nil so deployments without an app
	// metrics provider work unchanged.
	metrics atomic.Pointer[telemetry.EphemeralPeersMetrics]
}

// NewEphemeralManager instantiate new EphemeralManager
func NewEphemeralManager(store store.Store, peersManager peers.Manager) *EphemeralManager {
	lifecycle, cancel := context.WithCancel(context.Background())
	return &EphemeralManager{
		store:        store,
		peersManager: peersManager,

		lifeTime:      ephemeral.EphemeralLifeTime,
		cleanupWindow: cleanupWindow,
		lifecycle:     lifecycle,
		cancel:        cancel,
	}
}

// SetMetrics attaches a metrics collector. Safe to call once before
// LoadInitialPeers; later attachment is fine but earlier loads won't be
// reflected in the gauge. Pass nil to detach.
func (e *EphemeralManager) SetMetrics(m *telemetry.EphemeralPeersMetrics) {
	e.metrics.Store(m)
}

// LoadInitialPeers load from the database the ephemeral type of peers and schedule a cleanup procedure to the head
// of the linked list (to the most deprecated peer). At the end of cleanup it schedules the next cleanup to the new
// head.
func (e *EphemeralManager) LoadInitialPeers(ctx context.Context) {
	e.peersLock.Lock()
	defer e.peersLock.Unlock()

	if e.started || e.stopped {
		return
	}
	e.started = true
	e.loadEphemeralPeers(ctx)
	if e.headPeer != nil {
		e.scheduleCleanup(ctx, e.lifeTime)
	}
	e.scheduleReconcile(context.WithoutCancel(ctx))
}

// Stop cancels both cleanup paths and waits for in-flight writes to finish.
func (e *EphemeralManager) Stop() {
	e.peersLock.Lock()
	e.stopped = true
	e.cancel()

	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	if e.reconcileTimer != nil {
		e.reconcileTimer.Stop()
	}
	e.peersLock.Unlock()
	e.workers.Wait()
}

// OnPeerConnected remove the peer from the linked list of ephemeral peers. Because it has been called when the peer
// is active the manager will not delete it while it is active.
func (e *EphemeralManager) OnPeerConnected(ctx context.Context, peer *nbpeer.Peer) {
	if !peer.Ephemeral {
		return
	}

	log.WithContext(ctx).Tracef("remove peer from ephemeral list: %s", peer.ID)

	e.peersLock.Lock()
	defer e.peersLock.Unlock()
	if e.stopped {
		return
	}

	if e.removePeer(peer.ID) {
		e.metrics.Load().DecPending(1)
	}

	// stop the unnecessary timer
	if e.headPeer == nil && e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
}

// OnPeerDisconnected add the peer to the linked list of ephemeral peers. Because of the peer
// is inactive it will be deleted after the EphemeralLifeTime period.
func (e *EphemeralManager) OnPeerDisconnected(ctx context.Context, peer *nbpeer.Peer) {
	if !peer.Ephemeral {
		return
	}

	log.WithContext(ctx).Tracef("add peer to ephemeral list: %s", peer.ID)

	e.peersLock.Lock()
	defer e.peersLock.Unlock()
	if e.stopped {
		return
	}

	if e.isPeerOnList(peer.ID) {
		return
	}

	e.addPeer(peer.AccountID, peer.ID, e.newDeadLine())
	e.metrics.Load().IncPending()
	if e.timer == nil {
		delay := e.headPeer.deadline.Sub(timeNow()) + e.cleanupWindow
		if delay < 0 {
			delay = 0
		}
		e.scheduleCleanup(ctx, delay)
	}
}

// scheduleCleanup runs the cleanup after delay. The cleanup must not run on
// the caller's context: that is often a request's, such as the login of the
// peer that started tracking, and it is cancelled long before the delay is
// over, which would make every deletion of the cleanup fail. Its values are
// kept, for the logs.
func (e *EphemeralManager) scheduleCleanup(ctx context.Context, delay time.Duration) {
	e.scheduleNextCleanup(context.WithoutCancel(ctx), delay)
}

// scheduleNextCleanup runs the cleanup after delay on ctx as it is. A cleanup
// reschedules itself on its own context, which is already detached: wrapping
// it again would nest one more layer for every run.
func (e *EphemeralManager) scheduleNextCleanup(ctx context.Context, delay time.Duration) {
	if e.timer != nil {
		e.timer.Stop()
	}
	e.timer = time.AfterFunc(delay, func() {
		e.cleanup(ctx)
	})
}

func (e *EphemeralManager) scheduleReconcile(ctx context.Context) {
	e.reconcileTimer = time.AfterFunc(e.cleanupWindow, func() {
		e.reconcile(ctx)
	})
}

func (e *EphemeralManager) beginWork() bool {
	e.peersLock.Lock()
	defer e.peersLock.Unlock()
	if e.stopped {
		return false
	}
	e.workers.Add(1)
	return true
}

func (e *EphemeralManager) workContext(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(ctx, cleanupTimeout)
	stop := context.AfterFunc(e.lifecycle, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// reconcile recovers peers missed by this replica's local callbacks, including
// streams on a different Management instance that died without disconnecting.
// The database holds the last-seen deadline, so a failed deletion is eligible
// again without a new callback or an in-memory retry marker.
func (e *EphemeralManager) reconcile(ctx context.Context) {
	if !e.beginWork() {
		return
	}
	defer e.workers.Done()
	defer func() {
		e.peersLock.Lock()
		defer e.peersLock.Unlock()
		if !e.stopped {
			e.scheduleReconcile(ctx)
		}
	}()
	work, finish := e.workContext(ctx)
	defer finish()
	e.peersLock.Lock()
	after := e.reconcileAfter
	e.peersLock.Unlock()
	candidates, err := e.store.ListEphemeralPeersDue(work, ephemeral.EphemeralLifeTime, after, reconcileLimit)
	if err != nil {
		if work.Err() == nil {
			log.WithContext(work).Errorf("reconcile ephemeral peers: %v", err)
		}
		e.metrics.Load().CountCleanupError()
		return
	}
	e.peersLock.Lock()
	e.reconcileAfter = ""
	if len(candidates) == reconcileLimit {
		e.reconcileAfter = candidates[len(candidates)-1].ID
	}
	e.peersLock.Unlock()
	if len(candidates) == 0 {
		return
	}
	e.metrics.Load().CountCleanupRun()
	accounts := make(map[string][]string)
	for _, peer := range candidates {
		accounts[peer.AccountID] = append(accounts[peer.AccountID], peer.ID)
	}
	for accountID, peerIDs := range accounts {
		if work.Err() != nil {
			return
		}
		if err := e.peersManager.DeletePeers(work, accountID, peerIDs, activity.SystemInitiator, true); err != nil {
			log.WithContext(work).Errorf("reconcile cleanup for account %s: %v", accountID, err)
			e.metrics.Load().CountCleanupError()
		}
	}
}

func (e *EphemeralManager) loadEphemeralPeers(ctx context.Context) {
	peers, err := e.store.GetAllEphemeralPeers(ctx, store.LockingStrengthNone)
	if err != nil {
		log.WithContext(ctx).Debugf("failed to load ephemeral peers: %s", err)
		return
	}

	t := e.newDeadLine()
	for _, p := range peers {
		e.addPeer(p.AccountID, p.ID, t)
	}
	e.metrics.Load().AddPending(int64(len(peers)))

	log.WithContext(ctx).Debugf("loaded ephemeral peer(s): %d", len(peers))
}

func (e *EphemeralManager) cleanup(ctx context.Context) {
	if !e.beginWork() {
		return
	}
	defer e.workers.Done()
	work, finish := e.workContext(ctx)
	defer finish()
	log.Tracef("on ephemeral cleanup")
	deletePeers := make(map[string]*ephemeralPeer)

	e.peersLock.Lock()
	now := timeNow()
	for p := e.headPeer; p != nil; p = p.next {
		if now.Before(p.deadline) {
			break
		}

		deletePeers[p.id] = p
		e.headPeer = p.next
		if p.next == nil {
			e.tailPeer = nil
		}
	}

	if e.headPeer != nil && !e.stopped {
		delay := e.headPeer.deadline.Sub(timeNow()) + e.cleanupWindow
		if delay < 0 {
			delay = 0
		}
		e.scheduleNextCleanup(ctx, delay)
	} else {
		if e.timer != nil {
			e.timer.Stop()
		}
		e.timer = nil
	}

	e.peersLock.Unlock()

	// Drop the gauge for entries taken off the list. Failed batches are
	// scheduled for a later attempt while the manager remains active.
	if len(deletePeers) > 0 {
		e.metrics.Load().CountCleanupRun()
		e.metrics.Load().DecPending(int64(len(deletePeers)))
	}

	peerIDsPerAccount := make(map[string][]string)
	for id, p := range deletePeers {
		peerIDsPerAccount[p.accountID] = append(peerIDsPerAccount[p.accountID], id)
	}

	for accountID, peerIDs := range peerIDsPerAccount {
		log.WithContext(work).Debugf("cleanup: deleting %d ephemeral peers for account %s: %s", len(peerIDs), accountID, peerIDs)
		err := e.peersManager.DeletePeers(work, accountID, peerIDs, activity.SystemInitiator, true)
		if err != nil {
			log.WithContext(work).Errorf("failed to delete ephemeral peers: %s", err)
			e.metrics.Load().CountCleanupError()
			e.retry(ctx, accountID, peerIDs)
			continue
		}
		e.metrics.Load().CountPeersCleaned(int64(len(peerIDs)))
	}
}

func (e *EphemeralManager) retry(ctx context.Context, accountID string, peerIDs []string) {
	e.peersLock.Lock()
	defer e.peersLock.Unlock()
	if e.stopped {
		return
	}
	deadline := timeNow().Add(e.cleanupWindow)
	for _, id := range peerIDs {
		if !e.isPeerOnList(id) {
			e.addPeer(accountID, id, deadline)
			e.metrics.Load().IncPending()
		}
	}
	if e.headPeer != nil {
		e.scheduleCleanup(ctx, max(0, e.headPeer.deadline.Sub(timeNow())))
	}
}

func (e *EphemeralManager) addPeer(accountID string, peerID string, deadline time.Time) {
	ep := &ephemeralPeer{
		id:        peerID,
		accountID: accountID,
		deadline:  deadline,
	}

	switch {
	case e.headPeer == nil:
		e.headPeer, e.tailPeer = ep, ep
	case !deadline.Before(e.tailPeer.deadline):
		e.tailPeer.next = ep
		e.tailPeer = ep
	default:
		link := &e.headPeer
		for *link != nil && !deadline.Before((*link).deadline) {
			link = &(*link).next
		}
		ep.next = *link
		*link = ep
	}
}

// removePeer drops the entry from the linked list. Returns true if a
// matching entry was found and removed so callers can keep the pending
// metric gauge in sync.
func (e *EphemeralManager) removePeer(id string) bool {
	if e.headPeer == nil {
		return false
	}

	if e.headPeer.id == id {
		e.headPeer = e.headPeer.next
		if e.tailPeer.id == id {
			e.tailPeer = nil
		}
		return true
	}

	for p := e.headPeer; p.next != nil; p = p.next {
		if p.next.id == id {
			// if we remove the last element from the chain then set the last-1 as tail
			if e.tailPeer.id == id {
				e.tailPeer = p
			}
			p.next = p.next.next
			return true
		}
	}
	return false
}

func (e *EphemeralManager) isPeerOnList(id string) bool {
	for p := e.headPeer; p != nil; p = p.next {
		if p.id == id {
			return true
		}
	}
	return false
}

func (e *EphemeralManager) newDeadLine() time.Time {
	return timeNow().Add(e.lifeTime)
}
