// ha.go|signal/server/ha.go|rev 4.0.0

package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bitwisexornot/netbranch/shared/distributed"
	"github.com/bitwisexornot/netbranch/shared/signal/proto"
	"github.com/bitwisexornot/netbranch/signal/peer"
)

var errSignalHAUnavailable = status.Error(codes.Unavailable, "Signal cross-node routing is unavailable")

type signalHA struct {
	ctx       context.Context
	cancel    context.CancelFunc
	client    *distributed.Client
	registry  *distributed.Registry
	transport *distributed.SignalTransport

	// Add and shutdown share a lock so Wait cannot race new registrations.
	mu      sync.Mutex
	closing bool
	workers sync.WaitGroup

	redisHealthy atomic.Bool
	sessions     sync.Map // *peer.Peer -> *signalHASession
	claims       [64]chan struct{}
}

type signalHASession struct {
	peer     *peer.Peer
	owner    distributed.Owner
	ctx      context.Context
	cancel   context.CancelFunc
	ready    atomic.Bool
	deadline atomic.Pointer[time.Time]
}

func (s *signalHASession) live() bool {
	return s.ready.Load() && s.ctx.Err() == nil && s.peer.Stream.Context().Err() == nil &&
		time.Now().Before(*s.deadline.Load())
}

func (s *Server) startHA(ctx context.Context, config distributed.Config) error {
	client, err := distributed.NewClient(ctx, config)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	h := &signalHA{
		ctx:      ctx,
		cancel:   cancel,
		client:   client,
		registry: distributed.NewRegistry(client),
	}
	for i := range h.claims {
		h.claims[i] = make(chan struct{}, 1)
	}

	// The subscription can receive as soon as it becomes ready. Publish the HA
	// state to its callback before starting it. There are no active streams yet.
	s.ha = h
	h.transport, err = distributed.NewSignalTransport(
		ctx, client.Client, client.Namespace(), client.InstanceID(), client.SigningKey(), s.receiveHA,
	)
	if err != nil {
		cancel()
		_ = client.Close()
		return err
	}

	// The subscription and the command pool use separate connections.
	// Confirm both before exposing the node as ready.
	if !h.probeRedis() {
		h.close()
		return errSignalHAUnavailable
	}
	h.workers.Add(1)
	go h.watchRedis()
	return nil
}

// HAReady reports cross-node availability independently of Signal process
// liveness and local delivery to already connected peers.
func (s *Server) HAReady() bool {
	h := s.ha
	return h != nil && h.ctx.Err() == nil && h.redisHealthy.Load() && h.transport.Available()
}

func (h *signalHA) probeRedis() bool {
	ctx, cancel := context.WithTimeout(h.ctx, h.client.Timeout())
	defer cancel()
	ok := h.client.Ping(ctx).Err() == nil && ctx.Err() == nil
	h.redisHealthy.Store(ok)
	return ok
}

func (h *signalHA) watchRedis() {
	defer h.workers.Done()
	ticker := time.NewTicker(min(h.client.LeaseTTL()/3, time.Second))
	defer ticker.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-ticker.C:
			h.probeRedis()
		}
	}
}

func (h *signalHA) beginRegistration() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closing || h.ctx.Err() != nil {
		return false
	}
	h.workers.Add(1)
	return true
}

func (h *signalHA) operationContext(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(parent, h.client.Timeout())
	stop := context.AfterFunc(h.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (h *signalHA) close() {
	h.mu.Lock()
	h.closing = true
	h.mu.Unlock()
	h.cancel()
	_ = h.transport.Close()
	h.workers.Wait()
	_ = h.client.Close()
}

func (h *signalHA) session(p *peer.Peer) *signalHASession {
	value, found := h.sessions.Load(p)
	if !found {
		return nil
	}
	return value.(*signalHASession)
}

func (h *signalHA) setReady(p *peer.Peer) {
	if session := h.session(p); session != nil {
		session.ready.Store(true)
	}
}

func (h *signalHA) stopPeer(p *peer.Peer) {
	if session := h.session(p); session != nil {
		session.cancel()
	}
}

func (s *Server) registerHA(p *peer.Peer) error {
	h := s.ha
	if !h.beginRegistration() {
		return errSignalHAUnavailable
	}
	registered := false
	defer func() {
		if !registered {
			h.workers.Done()
		}
	}()
	ctx, done := h.operationContext(p.Stream.Context())
	defer done()

	// Serialize Redis Claim and local Register for streams of the same peer on
	// this process. The stripe wait remains bounded when Redis is unavailable.
	claim := h.claims[p.Id[0]%byte(len(h.claims))]
	select {
	case claim <- struct{}{}:
		defer func() { <-claim }()
	case <-ctx.Done():
		return errSignalHAUnavailable
	}
	if !s.HAReady() || ctx.Err() != nil {
		return errSignalHAUnavailable
	}
	if prior, found := s.registry.Get(p.Id); found {
		if prior.Authenticated && !p.Authenticated {
			return peer.ErrAuthenticatedPeerExists
		}
		if prior.StreamID >= p.StreamID {
			return peer.ErrPeerAlreadyRegistered
		}
	}
	token, err := distributed.NewToken()
	if err != nil {
		return status.Error(codes.Internal, "cannot allocate Signal peer session")
	}
	owner := distributed.Owner{Node: h.client.InstanceID(), Token: token, Authenticated: p.Authenticated}
	deadline := time.Now().Add(h.client.LeaseTTL())
	claimed, err := h.registry.Claim(ctx, p.Id, owner)
	if err != nil {
		// Redis could have committed the claim before the reply was lost.
		// Releasing this exact token cannot remove any subsequent owner.
		h.release(p.Id, owner)
		return errSignalHAUnavailable
	}
	if !claimed {
		return peer.ErrAuthenticatedPeerExists
	}
	if ctx.Err() != nil || h.ctx.Err() != nil || !time.Now().Before(deadline) {
		h.release(p.Id, owner)
		return errSignalHAUnavailable
	}
	if err := s.registry.Register(p); err != nil {
		h.release(p.Id, owner)
		return err
	}

	sessionCtx, cancel := context.WithCancel(h.ctx)
	session := &signalHASession{peer: p, owner: owner, ctx: sessionCtx, cancel: cancel}
	session.deadline.Store(&deadline)
	h.sessions.Store(p, session)
	registered = true
	go s.maintainHALease(session)
	return nil
}

func (h *signalHA) release(peerKey string, owner distributed.Owner) {
	// A fresh bounded context allows graceful stop to release the current lease.
	// An unavailable Redis instance leaves per-peer expiry to clear it.
	ctx, cancel := context.WithTimeout(context.Background(), h.client.Timeout())
	defer cancel()
	if _, err := h.registry.Release(ctx, peerKey, owner); err != nil {
		log.Debug("Signal HA could not release a peer lease before expiry")
	}
}

func (s *Server) maintainHALease(session *signalHASession) {
	h := s.ha
	p := session.peer
	defer h.workers.Done()
	defer func() {
		session.cancel()
		s.registry.Deregister(p)
		h.sessions.Delete(p)
		p.Cancel()
		h.release(p.Id, session.owner)
	}()
	ticker := time.NewTicker(h.client.LeaseTTL() / 3)
	defer ticker.Stop()
	expiry := time.NewTimer(time.Until(*session.deadline.Load()))
	defer expiry.Stop()
	for {
		select {
		case <-session.ctx.Done():
			return
		case <-p.Stream.Context().Done():
			return
		case <-expiry.C:
			return
		case <-ticker.C:
			if !s.renewHALease(session) {
				return
			}
			expiry.Reset(time.Until(*session.deadline.Load()))
		}
	}
}

func (s *Server) renewHALease(session *signalHASession) bool {
	h := s.ha
	start := time.Now()
	currentDeadline := *session.deadline.Load()
	if !start.Before(currentDeadline) {
		return false
	}
	ctx, cancel := context.WithDeadline(session.ctx, start.Add(min(h.client.Timeout(), currentDeadline.Sub(start))))
	defer cancel()
	owned, err := h.registry.Renew(ctx, session.peer.Id, session.owner)
	if !time.Now().Before(currentDeadline) || session.ctx.Err() != nil {
		return false
	}
	if err != nil {
		// Keep the previous conservative deadline after an uncertain renewal.
		return true
	}
	if !owned || ctx.Err() != nil {
		return false
	}
	// Redis counts the TTL from the write, so the request's monotonic start
	// gives a lower bound on when this owner can expire at the coordinator.
	nextDeadline := start.Add(h.client.LeaseTTL())
	session.deadline.Store(&nextDeadline)
	return true
}

func (h *signalHA) lookup(ctx context.Context, key string) (distributed.Owner, bool, error) {
	ctx, cancel := h.operationContext(ctx)
	defer cancel()
	return h.registry.Lookup(ctx, key)
}

func (s *Server) liveLocalSession(key string, expected *distributed.Owner) *signalHASession {
	p, found := s.registry.Get(key)
	if !found {
		return nil
	}
	session := s.ha.session(p)
	if session == nil || !session.live() {
		return nil
	}
	if expected != nil && session.owner != *expected {
		return nil
	}
	return session
}

func (s *Server) sendHA(ctx context.Context, msg *proto.EncryptedMessage, authenticated bool) (*proto.EncryptedMessage, error) {
	h := s.ha
	if !authenticated {
		owner, found, err := h.lookup(ctx, msg.Key)
		if err != nil {
			if errors.Is(err, distributed.ErrInvalidOwner) {
				return s.unavailableHA(ctx, msg)
			}
			return s.sendLocalDuringOutage(ctx, msg, authenticated)
		}
		if found && owner.Authenticated {
			return nil, legacyTakeoverError(msg.Key)
		}
	}

	lookupStart := time.Now()
	owner, found, err := h.lookup(ctx, msg.RemoteKey)
	if err != nil {
		if errors.Is(err, distributed.ErrInvalidOwner) {
			return s.unavailableHA(ctx, msg)
		}
		return s.sendLocalDuringOutage(ctx, msg, authenticated)
	}
	if !found {
		s.recordReceived(ctx, msg, labelRouteRemote)
		s.recordSendResult(ctx, labelRouteRemote, labelTypeNotConnected)
		return nil, errSignalHAUnavailable
	}
	if owner.Node == h.client.InstanceID() {
		session := s.liveLocalSession(msg.RemoteKey, &owner)
		if session == nil {
			return s.unavailableHA(ctx, msg)
		}
		return s.sendLocalHA(ctx, msg, session, lookupStart, authenticated)
	}

	publishCtx, done := h.operationContext(ctx)
	defer done()
	if err := h.transport.Publish(publishCtx, owner, authenticated, msg); err != nil {
		return s.unavailableHA(ctx, msg)
	}
	s.recordReceived(ctx, msg, labelRouteRemote)
	s.recordSendResult(ctx, labelRouteRemote, labelResultDelivered)
	return &proto.EncryptedMessage{}, nil
}

func (s *Server) unavailableHA(ctx context.Context, msg *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	s.recordReceived(ctx, msg, labelRouteRemote)
	s.recordSendResult(ctx, labelRouteRemote, labelTypeDispatch)
	return nil, errSignalHAUnavailable
}

func (s *Server) hasLocalLegacySender(key string) bool {
	session := s.liveLocalSession(key, nil)
	return session != nil && !session.owner.Authenticated
}

func (s *Server) sendLocalDuringOutage(ctx context.Context, msg *proto.EncryptedMessage, authenticated bool) (*proto.EncryptedMessage, error) {
	// A legacy caller needs an existing local legacy stream for local fallback,
	// whether the original Redis failure concerned the sender or recipient.
	if !authenticated && !s.hasLocalLegacySender(msg.Key) {
		return s.unavailableHA(ctx, msg)
	}
	start := time.Now()
	session := s.liveLocalSession(msg.RemoteKey, nil)
	if session == nil {
		return s.unavailableHA(ctx, msg)
	}
	return s.sendLocalHA(ctx, msg, session, start, authenticated)
}

func (s *Server) sendLocalHA(ctx context.Context, msg *proto.EncryptedMessage, session *signalHASession, lookupStart time.Time, authenticated bool) (*proto.EncryptedMessage, error) {
	s.recordReceived(ctx, msg, labelRouteLocal)
	result, err := s.forwardHA(ctx, msg, session, lookupStart, authenticated, true)
	s.recordSendResult(ctx, labelRouteLocal, result)
	switch status.Code(err) {
	case codes.PermissionDenied, codes.Unavailable:
		return nil, err
	}
	if result != labelResultDelivered {
		return nil, errSignalHAUnavailable
	}
	return &proto.EncryptedMessage{}, nil
}

func (s *Server) forwardHA(ctx context.Context, msg *proto.EncryptedMessage, session *signalHASession, lookupStart time.Time, authenticated, allowDegraded bool) (string, error) {
	ctx, cancel := context.WithDeadline(ctx, *session.deadline.Load())
	defer cancel()
	stop := context.AfterFunc(session.ctx, cancel)
	defer stop()
	return s.forwardMessage(ctx, msg, session.peer, lookupStart, func(ctx context.Context) error {
		return s.checkHASend(ctx, msg, session, authenticated, allowDegraded)
	})
}

func (s *Server) checkHASend(ctx context.Context, msg *proto.EncryptedMessage, session *signalHASession, authenticated, allowDegraded bool) error {
	if !session.live() {
		return errSignalHAUnavailable
	}
	h := s.ha
	if !authenticated {
		if s.peerAuth.required {
			return legacyTakeoverError(msg.Key)
		}
		sender, found, err := h.lookup(ctx, msg.Key)
		if err != nil && (errors.Is(err, distributed.ErrInvalidOwner) || !allowDegraded || !s.hasLocalLegacySender(msg.Key)) {
			return errSignalHAUnavailable
		}
		if found && sender.Authenticated {
			return legacyTakeoverError(msg.Key)
		}
	}
	// The local stream can still be waiting for its next heartbeat, and a
	// takeover can happen while the writer waits for the stream's send slot.
	// Check ownership again inside the slot, immediately before the write.
	actual, found, err := h.lookup(ctx, msg.RemoteKey)
	if err != nil {
		if errors.Is(err, distributed.ErrInvalidOwner) || !allowDegraded || (!authenticated && !s.hasLocalLegacySender(msg.Key)) {
			return errSignalHAUnavailable
		}
	} else if !found || actual != session.owner {
		return errSignalHAUnavailable
	}
	if !session.live() {
		return errSignalHAUnavailable
	}
	return ctx.Err()
}

func (s *Server) receiveHA(ctx context.Context, expected distributed.Owner, authenticated bool, msg *proto.EncryptedMessage) bool {
	if msg == nil || validatePeerKey(msg.RemoteKey) != nil || validatePeerKey(msg.Key) != nil {
		return false
	}
	if !authenticated && s.peerAuth.required {
		return false
	}
	start := time.Now()
	session := s.liveLocalSession(msg.RemoteKey, &expected)
	if session == nil {
		return false
	}
	result, err := s.forwardHA(ctx, msg, session, start, authenticated, false)
	return err == nil && result == labelResultDelivered && session.live() && ctx.Err() == nil
}
