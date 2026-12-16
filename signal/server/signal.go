package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	gproto "google.golang.org/protobuf/proto"

	"github.com/bitwisexornot/netbranch/signal/dispatcher"

	"github.com/bitwisexornot/netbranch/shared/distributed"
	"github.com/bitwisexornot/netbranch/shared/lifecycle"
	"github.com/bitwisexornot/netbranch/shared/profiling"
	"github.com/bitwisexornot/netbranch/shared/signal/proto"
	"github.com/bitwisexornot/netbranch/signal/metrics"
	"github.com/bitwisexornot/netbranch/signal/peer"
)

const (
	labelType              = "type"
	labelTypeError         = "error"
	labelTypeNotConnected  = "not_connected"
	labelTypeNotRegistered = "not_registered"
	labelTypeStream        = "stream"
	labelTypeTimeout       = "timeout"
	labelTypeDisconnected  = "disconnected"
	labelTypeDispatch      = "dispatch"

	labelResult          = "result"
	labelResultDelivered = "delivered"

	labelError                   = "error"
	labelErrorMissingId          = "missing_id"
	labelErrorInvalidId          = "invalid_id"
	labelErrorMissingMeta        = "missing_meta"
	labelErrorFailedHeader       = "failed_header"
	labelErrorFailedRegistration = "failed_registration"
	labelErrorPeerAuth           = "peer_auth"
	labelErrorAlreadyRegistered  = "already_registered"

	labelRegistrationStatus   = "status"
	labelRegistrationFound    = "found"
	labelRegistrationNotFound = "not_found"

	labelRoute       = "route"
	labelRouteLocal  = "local"
	labelRouteRemote = "remote"

	sendTimeout = 10 * time.Second

	applicationName = "signal"
)

var (
	ErrPeerRegisteredAgain = errors.New("peer registered again")
)

// messageDispatcher carries messages between peers connected to different
// Signal nodes.
type messageDispatcher interface {
	SendMessage(ctx context.Context, msg *proto.EncryptedMessage) (*proto.EncryptedMessage, error)
	ListenForMessages(ctx context.Context, id string, messageHandler func(context.Context, *proto.EncryptedMessage)) error
}

// Server an instance of a Signal server
type Server struct {
	lifecycle.StopHandlers
	registry *peer.Registry
	proto.UnimplementedSignalExchangeServer
	dispatcher messageDispatcher
	metrics    *metrics.AppMetrics

	successHeader metadata.MD

	sendTimeout time.Duration

	peerAuth *peerAuth
	ha       *signalHA
}

// NewServer creates a new Signal server
func NewServer(ctx context.Context, meter metric.Meter, metricsPrefix ...string) (*Server, error) {
	return NewServerWithPeerAuth(ctx, meter, PeerAuthConfig{}, metricsPrefix...)
}

// NewServerWithPeerAuth creates a new Signal server that checks the token bound to the peer keys.
func NewServerWithPeerAuth(ctx context.Context, meter metric.Meter, peerAuthCfg PeerAuthConfig, metricsPrefix ...string) (*Server, error) {
	return NewServerWithHA(ctx, meter, peerAuthCfg, nil, metricsPrefix...)
}

// NewServerWithHA enables Redis-backed ownership and cross-node routing when
// the operator has supplied a Signal HA configuration.
func NewServerWithHA(ctx context.Context, meter metric.Meter, peerAuthCfg PeerAuthConfig, haCfg *distributed.Config, metricsPrefix ...string) (*Server, error) {
	pa, err := newPeerAuth(peerAuthCfg)
	if err != nil {
		return nil, fmt.Errorf("peer auth: %w", err)
	}
	if haCfg != nil && pa == nil {
		return nil, errors.New("signal HA requires configured peer authentication keys")
	}
	if haCfg != nil && !peerAuthCfg.Required {
		return nil, errors.New("signal HA requires mandatory peer authentication (--peer-auth-required or server.peerAuth.required)")
	}

	appMetrics, err := metrics.NewAppMetrics(meter, metricsPrefix...)
	if err != nil {
		return nil, fmt.Errorf("creating app metrics: %v", err)
	}

	sTimeout := sendTimeout
	to := os.Getenv("NB_SIGNAL_SEND_TIMEOUT")
	if parsed, err := time.ParseDuration(to); err == nil && parsed > 0 {
		log.Trace("using custom send timeout ", parsed)
		sTimeout = parsed
	}

	s := &Server{
		registry:      peer.NewRegistry(appMetrics),
		metrics:       appMetrics,
		successHeader: metadata.Pairs(proto.HeaderRegistered, "1"),
		sendTimeout:   sTimeout,
		peerAuth:      pa,
	}

	if haCfg == nil {
		d, err := dispatcher.NewDispatcher(ctx, meter)
		if err != nil {
			return nil, fmt.Errorf("creating dispatcher: %w", err)
		}
		s.dispatcher = d
	} else if err := s.startHA(ctx, *haCfg); err != nil {
		return nil, fmt.Errorf("initializing Signal HA: %w", err)
	}

	s.OnStop(pa.start())

	stopProfiling := profiling.Start(applicationName)
	s.OnStop(stopProfiling)
	if s.ha != nil {
		s.OnStop(s.ha.close)
	}

	return s, nil
}

// Stop runs the handlers registered with OnStop.
func (s *Server) Stop() {
	s.RunStopHandlers()
}

// Send forwards a message to the signal peer
func (s *Server) Send(ctx context.Context, msg *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	if msg.GetRemoteKey() == legacyHealthCheckKey {
		s.recordReceived(ctx, msg, labelRouteRemote)
		s.recordSendResult(ctx, labelRouteRemote, labelResultDelivered)
		return &proto.EncryptedMessage{}, nil
	}
	if err := validatePeerKey(msg.GetRemoteKey()); err != nil {
		return nil, err
	}

	log.Tracef("received a new message to send from peer [%s] to peer [%s]", msg.Key, msg.RemoteKey)

	s.metrics.SendInflight.Add(ctx, 1)
	defer s.metrics.SendInflight.Add(ctx, -1)

	md, _ := metadata.FromIncomingContext(ctx)
	authenticated, err := s.peerAuth.authenticate(md, msg.Key)
	if err != nil {
		return nil, err
	}
	if !authenticated {
		if p, found := s.registry.Get(msg.Key); found && p.Authenticated {
			return nil, legacyTakeoverError(msg.Key)
		}
	}
	if s.ha != nil {
		if err := validatePeerKey(msg.GetKey()); err != nil {
			return nil, err
		}
		return s.sendHA(ctx, msg, authenticated)
	}

	if _, found := s.registry.Get(msg.RemoteKey); found {
		s.recordReceived(ctx, msg, labelRouteLocal)
		s.recordSendResult(ctx, labelRouteLocal, s.forwardMessageToPeer(ctx, msg))
		return &proto.EncryptedMessage{}, nil
	}

	s.recordReceived(ctx, msg, labelRouteRemote)
	resp, err := s.dispatcher.SendMessage(ctx, msg)
	if err != nil {
		s.recordSendResult(ctx, labelRouteRemote, labelTypeDispatch)
		return resp, err
	}
	s.recordSendResult(ctx, labelRouteRemote, labelResultDelivered)
	return resp, nil
}

// recordReceived counts msg as received through Send and records its size. A
// self-addressed message is also counted as a probe: the body is encrypted, so
// the addressing is the only thing that identifies a client heartbeat.
func (s *Server) recordReceived(ctx context.Context, msg *proto.EncryptedMessage, route string) {
	attrs := metric.WithAttributes(attribute.String(labelRoute, route))
	s.metrics.MessagesReceived.Add(ctx, 1, attrs)
	s.metrics.MessageSize.Record(ctx, int64(gproto.Size(msg)), attrs)
	if msg.Key == msg.RemoteKey {
		s.metrics.ProbeMessages.Add(ctx, 1, attrs)
	}
}

// recordSendResult counts the outcome of a message received through Send.
func (s *Server) recordSendResult(ctx context.Context, route, result string) {
	if result == labelResultDelivered {
		s.metrics.SendSuccess.Add(ctx, 1, metric.WithAttributes(attribute.String(labelRoute, route)))
		return
	}
	s.metrics.SendFailures.Add(ctx, 1, metric.WithAttributes(attribute.String(labelRoute, route), attribute.String(labelType, result)))
}

// ConnectStream connects to the exchange stream
func (s *Server) ConnectStream(stream proto.SignalExchange_ConnectStreamServer) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, err := s.RegisterPeer(stream, cancel)
	if err != nil {
		return err
	}

	defer s.DeregisterPeer(p)

	// needed to confirm that the peer has been registered so that the client can proceed
	err = stream.SendHeader(s.successHeader)
	if err != nil {
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorFailedHeader)))
		return err
	}
	if s.ha != nil {
		s.ha.setReady(p)
	}

	log.Debugf("peer connected [%s] [streamID %d] [authenticated: %t]", p.Id, p.StreamID, p.Authenticated)

	select {
	case <-stream.Context().Done():
		log.Debugf("peer stream closing [%s] [streamID %d] ", p.Id, p.StreamID)
		return nil
	case <-ctx.Done():
		return ErrPeerRegisteredAgain
	}
}

func (s *Server) RegisterPeer(stream proto.SignalExchange_ConnectStreamServer, cancel context.CancelFunc) (*peer.Peer, error) {
	log.Debugf("registering new peer")
	start := time.Now()
	id := metadata.ValueFromIncomingContext(stream.Context(), proto.HeaderId)
	if len(id) == 0 {
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorMissingId)))
		return nil, status.Errorf(codes.FailedPrecondition, "missing connection header: %s", proto.HeaderId)
	}
	if err := validatePeerKey(id[0]); err != nil {
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorInvalidId)))
		return nil, err
	}

	md, _ := metadata.FromIncomingContext(stream.Context())
	authenticated, err := s.peerAuth.authenticate(md, id[0])
	if err != nil {
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorPeerAuth)))
		return nil, err
	}

	p := peer.NewPeer(id[0], stream, cancel)
	p.Authenticated = authenticated
	register := s.registry.Register
	if s.ha != nil {
		register = s.registerHA
	}
	if err := register(p); err != nil {
		if errors.Is(err, peer.ErrAuthenticatedPeerExists) {
			s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorPeerAuth)))
			return nil, legacyTakeoverError(p.Id)
		}
		reason := labelErrorAlreadyRegistered
		if s.ha != nil && status.Code(err) == codes.Unavailable {
			reason = labelErrorFailedRegistration
		}
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, reason)))
		return nil, err
	}
	if s.ha == nil {
		err = s.dispatcher.ListenForMessages(stream.Context(), p.Id, func(ctx context.Context, msg *proto.EncryptedMessage) {
			s.forwardMessageToPeer(ctx, msg)
		})
		if err != nil {
			s.registry.Deregister(p)
			s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorFailedRegistration)))
			log.Errorf("error while registering message listener for peer [%s] %v", p.Id, err)
			return nil, status.Errorf(codes.Internal, "error while registering message listener")
		}
	}
	s.metrics.RegistrationDelay.Record(stream.Context(), float64(time.Since(start).Nanoseconds())/1e6)
	return p, nil
}

func (s *Server) DeregisterPeer(p *peer.Peer) {
	log.Debugf("peer disconnected [%s] [streamID %d] ", p.Id, p.StreamID)
	s.metrics.PeerConnectionDuration.Record(p.Stream.Context(), int64(time.Since(p.RegisteredAt).Seconds()))
	s.registry.Deregister(p)
	if s.ha != nil {
		s.ha.stopPeer(p)
	}
}

// forwardMessageToPeer writes msg to its destination stream on this node and
// returns labelResultDelivered or the failure type.
func (s *Server) forwardMessageToPeer(ctx context.Context, msg *proto.EncryptedMessage) string {
	lookupStart := time.Now()
	dstPeer, _ := s.registry.Get(msg.RemoteKey)
	result, _ := s.forwardMessage(ctx, msg, dstPeer, lookupStart, nil)
	return result
}

func (s *Server) forwardMessage(ctx context.Context, msg *proto.EncryptedMessage, dstPeer *peer.Peer, lookupStart time.Time, check func(context.Context) error) (string, error) {
	if dstPeer == nil {
		s.metrics.GetRegistrationDelay.Record(ctx, float64(time.Since(lookupStart).Nanoseconds())/1e6, metric.WithAttributes(attribute.String(labelType, labelTypeStream), attribute.String(labelRegistrationStatus, labelRegistrationNotFound)))
		s.metrics.MessageForwardFailures.Add(ctx, 1, metric.WithAttributes(attribute.String(labelType, labelTypeNotConnected)))
		log.Tracef("message from peer [%s] can't be forwarded to peer [%s] because destination peer is not connected", msg.Key, msg.RemoteKey)
		// todo respond to the sender?
		return labelTypeNotConnected, nil
	}

	s.metrics.GetRegistrationDelay.Record(ctx, float64(time.Since(lookupStart).Nanoseconds())/1e6, metric.WithAttributes(attribute.String(labelType, labelTypeStream), attribute.String(labelRegistrationStatus, labelRegistrationFound)))
	start := time.Now()

	err := dstPeer.SendContext(ctx, msg, s.sendTimeout, check)
	result := labelResultDelivered
	switch {
	case err == nil:
	case errors.Is(err, context.Canceled):
		result = labelTypeDisconnected
	case errors.Is(err, context.DeadlineExceeded):
		result = labelTypeTimeout
	default:
		log.Tracef("error while forwarding message from peer [%s] to peer [%s]: %v", msg.Key, msg.RemoteKey, err)
		result = labelTypeError
	}

	s.metrics.MessageForwardLatency.Record(ctx, float64(time.Since(start).Nanoseconds())/1e6, metric.WithAttributes(attribute.String(labelType, labelTypeStream), attribute.String(labelResult, result)))
	if result == labelResultDelivered {
		s.metrics.MessagesForwarded.Add(ctx, 1)
	} else {
		s.metrics.MessageForwardFailures.Add(ctx, 1, metric.WithAttributes(attribute.String(labelType, result)))
	}
	return result, err
}
