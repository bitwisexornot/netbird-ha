// server.go|management/internals/shared/grpc/server.go|rev 4.0.0

package grpc

import (
	"context"
	"errors"
	"fmt"
	"github.com/bitwisexornot/netbranch/management/server/authority"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/golang/protobuf/proto" // nolint
	"github.com/golang/protobuf/ptypes/timestamp"
	"github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/realip"
	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/bitwisexornot/netbranch/shared/management/grpc"

	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map"
	rpservice "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/service"
	nbconfig "github.com/bitwisexornot/netbranch/management/internals/server/config"
	"github.com/bitwisexornot/netbranch/management/server/job"

	"github.com/bitwisexornot/netbranch/management/server/integrations/integrated_validator"
	"github.com/bitwisexornot/netbranch/management/server/store"

	"github.com/bitwisexornot/netbranch/encryption"
	"github.com/bitwisexornot/netbranch/management/server/account"
	"github.com/bitwisexornot/netbranch/management/server/activity"
	"github.com/bitwisexornot/netbranch/management/server/auth"
	nbcache "github.com/bitwisexornot/netbranch/management/server/cache"
	nbContext "github.com/bitwisexornot/netbranch/management/server/context"
	nbpeer "github.com/bitwisexornot/netbranch/management/server/peer"
	"github.com/bitwisexornot/netbranch/management/server/settings"
	"github.com/bitwisexornot/netbranch/management/server/telemetry"
	"github.com/bitwisexornot/netbranch/management/server/types"
	"github.com/bitwisexornot/netbranch/shared/management/certposture"
	"github.com/bitwisexornot/netbranch/shared/management/networkmap/nmdata"
	"github.com/bitwisexornot/netbranch/shared/management/proto"
	internalStatus "github.com/bitwisexornot/netbranch/shared/management/status"
)

const (
	envLogBlockedPeers = "NB_LOG_BLOCKED_PEERS"
	envBlockPeers      = "NB_BLOCK_SAME_PEERS"
	envConcurrentSyncs = "NB_MAX_CONCURRENT_SYNCS"

	defaultSyncLim = 1000
)

// Server an instance of a Management gRPC API server
type Server struct {
	accountManager  account.Manager
	settingsManager settings.Manager
	proto.UnimplementedManagementServiceServer
	jobManager     *job.Manager
	config         *nbconfig.Config
	secretsManager SecretsManager
	appMetrics     telemetry.AppMetrics
	peerLocks      sync.Map
	authManager    auth.Manager
	sessionStore   *auth.SessionStore
	challenger     *certposture.Challenger

	logBlockedPeers          bool
	blockPeersWithSameConfig bool
	integratedPeerValidator  integrated_validator.IntegratedValidator

	loginFilter *loginFilter

	networkMapController network_map.Controller

	syncSem        atomic.Int32
	syncLimEnabled bool
	syncLim        int32

	reverseProxyManager rpservice.Manager
	reverseProxyMu      sync.RWMutex

	// draining makes ending sync streams of regular peers skip their disconnect write;
	// the liveness controller's Release retires all of this instance's connections.
	draining atomic.Bool
}

// ServerOption configures an optional Management server dependency.
type ServerOption func(*Server)

// WithLoginFilterStore enables the shared admission counter for Management HA.
func WithLoginFilterStore(store nbcache.Store) ServerOption {
	return func(s *Server) {
		s.loginFilter.shared = store
	}
}

// NewServer creates a new Management server
func NewServer(
	config *nbconfig.Config,
	accountManager account.Manager,
	settingsManager settings.Manager,
	jobManager *job.Manager,
	secretsManager SecretsManager,
	appMetrics telemetry.AppMetrics,
	authManager auth.Manager,
	integratedPeerValidator integrated_validator.IntegratedValidator,
	networkMapController network_map.Controller,
	sessionStore *auth.SessionStore,
	options ...ServerOption,
) (*Server, error) {
	if appMetrics != nil {
		// update gauge based on number of connected peers which is equal to open gRPC streams
		err := appMetrics.GRPCMetrics().RegisterConnectedStreams(func() int64 {
			return int64(networkMapController.CountStreams())
		})
		if err != nil {
			return nil, err
		}
	}

	logBlockedPeers := strings.ToLower(os.Getenv(envLogBlockedPeers)) == "true"
	blockPeersWithSameConfig := strings.ToLower(os.Getenv(envBlockPeers)) == "true"

	syncLim := int32(defaultSyncLim)
	syncLimEnabled := true
	if syncLimStr := os.Getenv(envConcurrentSyncs); syncLimStr != "" {
		syncLimParsed, err := strconv.Atoi(syncLimStr)
		if err != nil {
			log.Errorf("invalid value for %s: %v using %d", envConcurrentSyncs, err, defaultSyncLim)
		} else {
			//nolint:gosec
			syncLim = int32(syncLimParsed)
			if syncLim < 0 {
				syncLimEnabled = false
			}
		}
	}

	serverKey, err := secretsManager.GetWGKey()
	if err != nil {
		return nil, fmt.Errorf("get server WireGuard key: %w", err)
	}

	s := &Server{
		challenger:               newCertChallenger(config.DataStoreEncryptionKey, serverKey),
		jobManager:               jobManager,
		accountManager:           accountManager,
		settingsManager:          settingsManager,
		config:                   config,
		secretsManager:           secretsManager,
		authManager:              authManager,
		appMetrics:               appMetrics,
		logBlockedPeers:          logBlockedPeers,
		blockPeersWithSameConfig: blockPeersWithSameConfig,
		integratedPeerValidator:  integratedPeerValidator,
		networkMapController:     networkMapController,
		sessionStore:             sessionStore,

		loginFilter: newLoginFilter(),

		syncLim:        syncLim,
		syncLimEnabled: syncLimEnabled,
	}
	for _, option := range options {
		option(s)
	}
	return s, nil
}

func (s *Server) GetServerKey(ctx context.Context, req *proto.Empty) (*proto.ServerKeyResponse, error) {
	ip := ""
	p, ok := peer.FromContext(ctx)
	if ok {
		ip = p.Addr.String()
	}

	log.WithContext(ctx).Tracef("GetServerKey request from %s", ip)

	// todo introduce something more meaningful with the key expiration/rotation
	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountGetKeyRequest()
	}
	now := time.Now().Add(24 * time.Hour)
	secs := now.Unix()
	nanos := int32(now.Nanosecond())
	expiresAt := &timestamp.Timestamp{Seconds: secs, Nanos: nanos}

	key, err := s.secretsManager.GetWGKey()
	if err != nil {
		log.WithContext(ctx).Errorf("failed to get wireguard key: %v", err)
		return nil, errors.New("failed to get wireguard key")
	}

	return &proto.ServerKeyResponse{
		Key:       key.PublicKey().String(),
		ExpiresAt: expiresAt,
	}, nil
}

func getRealIP(ctx context.Context) net.IP {
	if addr, ok := realip.FromContext(ctx); ok {
		return net.IP(addr.AsSlice())
	}
	return nil
}

func (s *Server) Job(srv proto.ManagementService_JobServer) error {
	reqStart := time.Now()
	ctx := srv.Context()

	peerKey, err := s.handleHandshake(ctx, srv)
	if err != nil {
		return err
	}

	accountID, err := s.accountManager.GetAccountIDForPeerKey(ctx, peerKey.String())
	if err != nil {
		//nolint:staticcheck
		ctx = context.WithValue(ctx, nbContext.AccountIDKey, "UNKNOWN")
		log.WithContext(ctx).Tracef("peer %s is not registered", peerKey.String())
		if errStatus, ok := internalStatus.FromError(err); ok && errStatus.Type() == internalStatus.NotFound {
			return status.Errorf(codes.PermissionDenied, "peer is not registered")
		}
		return err
	}
	//nolint:staticcheck
	ctx = context.WithValue(ctx, nbContext.AccountIDKey, accountID)
	peer, err := s.accountManager.GetStore().GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, peerKey.String())
	if err != nil {
		return status.Errorf(codes.Unauthenticated, "peer is not registered")
	}

	deadline, err := s.liveLease(ctx, peerKey.String())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	s.startResponseReceiver(ctx, srv)

	updates := s.jobManager.CreateJobChannel(ctx, accountID, peer.ID)
	log.WithContext(ctx).Debugf("Job: took %v", time.Since(reqStart))

	return s.sendJobsLoop(ctx, accountID, peerKey, peer, updates, srv)
}

// Sync validates the existence of a connecting peer, sends an initial state (all available for the connecting peers) and
// notifies the connected peer of any updates (e.g. new peers under the same account)
func (s *Server) Sync(req *proto.EncryptedMessage, srv proto.ManagementService_SyncServer) error {
	if s.syncLimEnabled && s.syncSem.Load() >= s.syncLim {
		return status.Errorf(codes.ResourceExhausted, "too many concurrent sync requests, please try again later")
	}
	s.syncSem.Add(1)

	reqStart := time.Now()
	syncStart := reqStart.UTC()

	ctx := srv.Context()

	syncReq := &proto.SyncRequest{}
	peerKey, err := s.parseRequest(ctx, req, syncReq)
	if err != nil {
		s.syncSem.Add(-1)
		return err
	}
	realIP := getRealIP(ctx)
	sRealIP := realIP.String()
	if _, err := s.liveLease(ctx, peerKey.String()); err != nil {
		s.syncSem.Add(-1)
		return err
	}
	storeAuth := s.authManager.(auth.PeerManager).Authority()
	browser, err := storeAuth.Browser(ctx, peerKey.String())
	if err != nil {
		s.syncSem.Add(-1)
		return peerAuthorityError(err)
	}
	if browser && (syncReq.GetEndpoint() != nil || syncReq.GetMeta().GetGoOS() != "js") {
		s.syncSem.Add(-1)
		return deniedPeer()
	}
	var endpointStream *endpointSession
	if browser {
		endpointStream = &endpointSession{disabled: true, browser: true}
	} else {
		endpointStream, err = s.endpointStream(syncReq.GetEndpoint())
	}
	if err == nil {
		endpointStream.store = storeAuth
		endpointStream.identity = &s.config.Identity
	}
	if err != nil {
		s.syncSem.Add(-1)
		return err
	}
	peerMeta := extractPeerMeta(ctx, syncReq.GetMeta())
	peerMeta.Certificates = s.verifiedCertificates(ctx, peerKey, syncReq.GetMeta().GetCertificateProofs())

	metahashed := metaHash(peerMeta)
	if s.loginFilter.shared == nil && !s.loginFilter.allowLogin(peerKey.String(), metahashed) {
		if s.appMetrics != nil {
			s.appMetrics.GRPCMetrics().CountSyncRequestBlocked()
		}
		if s.logBlockedPeers {
			log.WithContext(ctx).Tracef("peer %s with meta hash %d is blocked from syncing", peerKey.String(), metahashed)
		}
		if s.blockPeersWithSameConfig {
			s.syncSem.Add(-1)
			return mapError(ctx, internalStatus.ErrPeerAlreadyLoggedIn)
		}
	}

	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountSyncRequest()
	}

	//nolint:staticcheck
	ctx = context.WithValue(ctx, nbContext.PeerIDKey, peerKey.String())

	accountID, err := s.accountManager.GetAccountIDForPeerKey(ctx, peerKey.String())
	if err != nil {
		//nolint:staticcheck
		ctx = context.WithValue(ctx, nbContext.AccountIDKey, "UNKNOWN")
		log.WithContext(ctx).Tracef("peer %s is not registered", peerKey.String())
		if errStatus, ok := internalStatus.FromError(err); ok && errStatus.Type() == internalStatus.NotFound {
			s.syncSem.Add(-1)
			return status.Errorf(codes.PermissionDenied, "peer is not registered")
		}
		s.syncSem.Add(-1)
		return err
	}

	//nolint:staticcheck
	ctx = context.WithValue(ctx, nbContext.AccountIDKey, accountID)

	start := time.Now()
	unlock := s.acquirePeerLockByUID(ctx, peerKey.String())
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	log.WithContext(ctx).Tracef("acquired peer lock for peer %s took %v", peerKey.String(), time.Since(start))

	log.WithContext(ctx).Debugf("Sync request from peer [%s] [%s]", req.WgPubKey, sRealIP)

	if syncReq.GetMeta() == nil {
		log.WithContext(ctx).Tracef("peer system meta has to be provided on sync. Peer %s, remote addr %s", peerKey.String(), realIP)
	}

	if s.loginFilter.shared == nil {
		s.loginFilter.addLogin(peerKey.String(), metahashed)
	} else {
		allowed, err := s.loginFilter.recordSharedSync(ctx, peerKey.String(), metahashed)
		if err != nil {
			s.syncSem.Add(-1)
			return status.Error(codes.Unavailable, err.Error())
		}
		if !allowed {
			if s.appMetrics != nil {
				s.appMetrics.GRPCMetrics().CountSyncRequestBlocked()
			}
			s.syncSem.Add(-1)
			return mapError(ctx, internalStatus.ErrPeerAlreadyLoggedIn)
		}
	}

	settings, err := s.settingsManager.GetSettings(ctx, accountID, activity.SystemInitiator)
	if err != nil {
		log.WithContext(ctx).Debugf("error while getting settings for peer %s: %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		return status.Errorf(codes.Internal, "error handling request")
	}

	peer, netMap, postureChecks, dnsFwdPort, err := s.accountManager.SyncAndMarkPeer(ctx, accountID, peerKey.String(), peerMeta, realIP, syncStart, settings)
	if err != nil {
		log.WithContext(ctx).Debugf("error while syncing peer %s: %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		return mapError(ctx, err)
	}

	owner := s.syncOwnerCheck(accountID, peer.ID, syncStart.UnixNano())
	ownerCheck := syncSessionCheck(func(ctx context.Context) error {
		if _, err := s.liveLease(ctx, peerKey.String()); err != nil {
			return err
		}
		return owner.verify(ctx)
	})
	if err := ownerCheck.verify(ctx); err != nil {
		s.syncSem.Add(-1)
		s.cancelPeerRoutinesWithoutLock(context.WithoutCancel(ctx), accountID, peer, syncStart, nil)
		return err
	}

	trackChallenge := func() { s.accountManager.TrackCertificateChallenges(ctx, accountID, peer.ID, syncStart) }
	initialSnapshot, err := s.sendInitialSync(ctx, peerKey, peer, netMap, postureChecks, srv, dnsFwdPort, settings, trackChallenge, ownerCheck, endpointStream)
	if err != nil {
		log.WithContext(ctx).Debugf("error while sending initial sync for %s: %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		s.cancelPeerRoutinesWithoutLock(context.WithoutCancel(ctx), accountID, peer, syncStart, nil)
		return err
	}

	updates, err := s.networkMapController.OnPeerConnected(ctx, accountID, peer.ID)
	if err != nil {
		log.WithContext(ctx).Debugf("error while notify peer connected for %s: %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		s.cancelPeerRoutinesWithoutLock(context.WithoutCancel(ctx), accountID, peer, syncStart, nil)
		return err
	}

	if err = s.accountManager.CheckPeerMaySync(ctx, accountID, peerKey.String(), settings); err != nil {
		log.WithContext(ctx).Debugf("peer %s may no longer sync after connecting: %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		s.cancelPeerRoutinesWithoutLock(context.WithoutCancel(ctx), accountID, peer, syncStart, updates)
		return mapError(ctx, err)
	}

	if err := ownerCheck.verify(ctx); err != nil {
		s.syncSem.Add(-1)
		s.cancelPeerRoutinesWithoutLock(context.WithoutCancel(ctx), accountID, peer, syncStart, updates)
		return err
	}

	if observer, ok := s.networkMapController.(interface {
		SetPeerSessionSnapshot(string, string, chan *network_map.UpdateMessage, *proto.SyncResponse)
	}); ok {
		observer.SetPeerSessionSnapshot(accountID, peer.ID, updates, initialSnapshot)
	}

	if refresh, ok := s.secretsManager.(interface {
		SetupSessionRefresh(context.Context, string, string, PeerAuthKeys, chan *network_map.UpdateMessage)
	}); ok {
		refresh.SetupSessionRefresh(ctx, accountID, peer.ID, peerAuthKeys(peer), updates)
	} else {
		s.secretsManager.SetupRefresh(ctx, accountID, peer.ID, peerAuthKeys(peer))
	}

	unlock()
	unlock = nil

	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountSyncRequestDuration(time.Since(reqStart), accountID)
	}
	log.WithContext(ctx).Debugf("Sync took %s", time.Since(reqStart))

	s.syncSem.Add(-1)

	return PeerUpdateHandlerFactory(peerKey, updates, s.secretsManager, s.challenger,
		trackChallenge,
		srv, func() { s.cancelPeerRoutines(ctx, accountID, peer, syncStart, updates) }).
		withSyncSessionCheck(ownerCheck).withLease(s.liveLease).withPolicy(s, initialSnapshot).withEndpoint(endpointStream).
		WithMetrics(s.appMetrics).HandleUpdates(ctx)
}

func (s *Server) handleHandshake(ctx context.Context, srv proto.ManagementService_JobServer) (wgtypes.Key, error) {
	hello, err := srv.Recv()
	if err != nil {
		return wgtypes.Key{}, status.Errorf(codes.InvalidArgument, "missing hello: %v", err)
	}

	jobReq := &proto.JobRequest{}
	peerKey, err := s.parseRequest(ctx, hello, jobReq)
	if err != nil {
		return wgtypes.Key{}, err
	}

	return peerKey, nil
}

func (s *Server) startResponseReceiver(ctx context.Context, srv proto.ManagementService_JobServer) {
	go func() {
		for {
			msg, err := srv.Recv()
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
					return
				}
				log.WithContext(ctx).Warnf("recv job response error: %v", err)
				return
			}

			jobResp := &proto.JobResponse{}
			if _, err := s.parseRequest(ctx, msg, jobResp); err != nil {
				log.WithContext(ctx).Warnf("invalid job response: %v", err)
				continue
			}

			if err := s.jobManager.HandleResponse(ctx, jobResp, msg.WgPubKey); err != nil {
				log.WithContext(ctx).Errorf("handle job response failed: %v", err)
			}
		}
	}()
}

func (s *Server) sendJobsLoop(ctx context.Context, accountID string, peerKey wgtypes.Key, peer *nbpeer.Peer, updates *job.Channel, srv proto.ManagementService_JobServer) error {
	// todo figure out better error handling strategy
	defer s.jobManager.CloseChannel(ctx, accountID, peer.ID, updates)

	for {
		if _, err := s.liveLease(ctx, peerKey.String()); err != nil {
			return err
		}
		poll, stop := context.WithTimeout(ctx, syncSessionCheckInterval)
		event, err := updates.Event(poll)
		stop()
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			continue
		}
		if err != nil {
			if errors.Is(err, job.ErrJobChannelClosed) {
				log.WithContext(ctx).Debugf("jobs channel for peer %s was closed", peerKey.String())
				return nil
			}

			// happens when connection drops, e.g. client disconnects
			log.WithContext(ctx).Debugf("stream of peer %s has been closed", peerKey.String())
			return ctx.Err()
		}

		if _, err := s.liveLease(ctx, peerKey.String()); err != nil {
			return err
		}
		if err := s.sendJob(ctx, peerKey, event, srv); err != nil {
			log.WithContext(ctx).Warnf("send job failed: %v", err)
			return nil
		}
	}
}

// sendJob encrypts the update message using the peer key and the server's wireguard key,
// then sends the encrypted message to the connected peer via the sync server.
func (s *Server) sendJob(ctx context.Context, peerKey wgtypes.Key, job *job.Event, srv proto.ManagementService_JobServer) error {
	wgKey, err := s.secretsManager.GetWGKey()
	if err != nil {
		log.WithContext(ctx).Errorf("failed to get wg key for peer %s: %v", peerKey.String(), err)
		return status.Errorf(codes.Internal, "failed processing job message")
	}

	encryptedResp, err := encryption.EncryptMessage(peerKey, wgKey, job.Request)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to encrypt job for peer %s: %v", peerKey.String(), err)
		return status.Errorf(codes.Internal, "failed processing job message")
	}
	err = srv.Send(&proto.EncryptedMessage{
		WgPubKey: wgKey.PublicKey().String(),
		Body:     encryptedResp,
	})
	if err != nil {
		return status.Errorf(codes.Internal, "failed sending job message")
	}
	log.WithContext(ctx).Debugf("sent a job to peer: %s", peerKey.String())
	return nil
}

// cancelPeerRoutines tears down the stream under the peer lock.
func (s *Server) cancelPeerRoutines(ctx context.Context, accountID string, peer *nbpeer.Peer, streamStartTime time.Time, session chan *network_map.UpdateMessage) {
	uncanceledCTX := context.WithoutCancel(ctx)
	unlock := s.acquirePeerLockByUID(uncanceledCTX, peer.Key)
	defer unlock()

	s.cancelPeerRoutinesWithoutLock(uncanceledCTX, accountID, peer, streamStartTime, session)
}

// cancelPeerRoutinesWithoutLock tears down the stream of the session identified by streamStartTime
// and its updates channel. A nil session means the stream failed before it registered a channel;
// the controller then closes any channel still registered.
func (s *Server) cancelPeerRoutinesWithoutLock(ctx context.Context, accountID string, peer *nbpeer.Peer, streamStartTime time.Time, session chan *network_map.UpdateMessage) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if !s.skipDisconnectWrite(peer) {
		var err error
		if manager, ok := s.accountManager.(interface {
			OnPeerSessionDisconnected(context.Context, string, *nbpeer.Peer, time.Time) error
		}); ok {
			err = manager.OnPeerSessionDisconnected(ctx, accountID, peer, streamStartTime)
		} else {
			err = s.accountManager.OnPeerDisconnected(ctx, accountID, peer.Key, streamStartTime)
		}
		if err != nil {
			log.WithContext(ctx).Errorf("failed to disconnect peer %s properly: %v", peer.Key, err)
		}
	}
	if session == nil && s.config != nil && s.config.ManagementHAConfigFile != "" {
		// A failed HA candidate never owned this replica's notification
		// channel. Its exact DB session cleanup above cannot close another
		// stream's channel or cancel another credential refresh.
		s.accountManager.UntrackCertificateChallenges(accountID, peer.ID, streamStartTime)
		return
	}
	if !s.networkMapController.OnPeerDisconnected(ctx, accountID, peer.ID, session) {
		log.WithContext(ctx).Debugf("skipped peer routines teardown for %s: a newer session owns the peer", peer.Key)
		return
	}
	s.secretsManager.CancelRefresh(peer.ID)
	s.accountManager.UntrackCertificateChallenges(accountID, peer.ID, streamStartTime)

	log.WithContext(ctx).Debugf("peer %s has been disconnected", peer.Key)
}

// skipDisconnectWrite reports whether the disconnect write of an ending stream is left to
// the shutdown release of the liveness controller. Embedded proxy peers always write their
// own because their disconnect refreshes the network maps of the peers using them.
func (s *Server) skipDisconnectWrite(peer *nbpeer.Peer) bool {
	return s.draining.Load() && !peer.ProxyMeta.Embedded
}

// StartDraining makes ending sync streams of regular peers skip their disconnect write.
func (s *Server) StartDraining() {
	s.draining.Store(true)
}

func (s *Server) acquirePeerLockByUID(ctx context.Context, uniqueID string) (unlock func()) {
	log.WithContext(ctx).Tracef("acquiring peer lock for ID %s", uniqueID)

	start := time.Now()
	value, _ := s.peerLocks.LoadOrStore(uniqueID, &sync.RWMutex{})
	mtx := value.(*sync.RWMutex)
	mtx.Lock()
	log.WithContext(ctx).Tracef("acquired peer lock for ID %s in %v", uniqueID, time.Since(start))
	start = time.Now()

	unlock = func() {
		mtx.Unlock()
		log.WithContext(ctx).Tracef("released peer lock for ID %s in %v", uniqueID, time.Since(start))
	}

	return unlock
}

// maps internal internalStatus.Error to gRPC status.Error
func mapError(ctx context.Context, err error) error {
	if errors.Is(err, authority.ErrUnavailable) {
		return unavailablePeer()
	}
	if errors.Is(err, authority.ErrDenied) || errors.Is(err, authority.ErrPending) {
		return deniedPeer()
	}
	if e, ok := internalStatus.FromError(err); ok {
		switch e.Type() {
		case internalStatus.PermissionDenied:
			return status.Error(codes.PermissionDenied, e.Message)
		case internalStatus.Unauthorized:
			return status.Error(codes.PermissionDenied, e.Message)
		case internalStatus.Unauthenticated:
			return status.Error(codes.PermissionDenied, e.Message)
		case internalStatus.PreconditionFailed:
			return status.Error(codes.FailedPrecondition, e.Message)
		case internalStatus.NotFound:
			return status.Error(codes.NotFound, e.Message)
		default:
		}
	}
	if errors.Is(err, internalStatus.ErrPeerAlreadyLoggedIn) {
		return status.Error(codes.PermissionDenied, internalStatus.ErrPeerAlreadyLoggedIn.Error())
	}
	if errors.Is(err, internalStatus.ErrPeerSyncSuperseded) {
		return status.Error(codes.Aborted, internalStatus.ErrPeerSyncSuperseded.Error())
	}
	log.WithContext(ctx).Errorf("got an unhandled error: %s", err)
	return status.Errorf(codes.Internal, "failed handling request")
}

func extractPeerMeta(ctx context.Context, meta *proto.PeerSystemMeta) nbpeer.PeerSystemMeta {
	if meta == nil {
		return nbpeer.PeerSystemMeta{}
	}

	osVersion := cleanClientString(meta.GetOSVersion())
	if osVersion == "" {
		osVersion = cleanClientString(meta.GetCore())
	}

	networkAddresses := make([]nbpeer.NetworkAddress, 0, len(meta.GetNetworkAddresses()))
	for _, addr := range meta.GetNetworkAddresses() {
		netAddr, err := netip.ParsePrefix(addr.GetNetIP())
		if err != nil {
			log.WithContext(ctx).Warnf("failed to parse netip address, %s: %v", addr.GetNetIP(), err)
			continue
		}
		networkAddresses = append(networkAddresses, nbpeer.NetworkAddress{
			NetIP: netAddr,
			Mac:   cleanClientString(addr.GetMac()),
		})
	}

	files := make([]nbpeer.File, 0, len(meta.GetFiles()))
	for _, file := range meta.GetFiles() {
		files = append(files, nbpeer.File{
			Path:             cleanClientString(file.GetPath()),
			Exist:            file.GetExist(),
			ProcessIsRunning: file.GetProcessIsRunning(),
		})
	}

	return nbpeer.PeerSystemMeta{
		Hostname:           cleanClientString(meta.GetHostname()),
		GoOS:               cleanClientString(meta.GetGoOS()),
		Kernel:             cleanClientString(meta.GetKernel()),
		Platform:           cleanClientString(meta.GetPlatform()),
		OS:                 cleanClientString(meta.GetOS()),
		OSVersion:          osVersion,
		WtVersion:          cleanClientString(meta.GetNetbranchVersion()),
		UIVersion:          cleanClientString(meta.GetUiVersion()),
		KernelVersion:      cleanClientString(meta.GetKernelVersion()),
		NetworkAddresses:   networkAddresses,
		SystemSerialNumber: cleanClientString(meta.GetSysSerialNumber()),
		SystemProductName:  cleanClientString(meta.GetSysProductName()),
		SystemManufacturer: cleanClientString(meta.GetSysManufacturer()),
		SystemHardwareUUID: cleanClientString(meta.GetSysHardwareUUID()),
		Environment: nbpeer.Environment{
			Cloud:    cleanClientString(meta.GetEnvironment().GetCloud()),
			Platform: cleanClientString(meta.GetEnvironment().GetPlatform()),
		},
		Flags: nbpeer.Flags{
			RosenpassEnabled:      meta.GetFlags().GetRosenpassEnabled(),
			RosenpassPermissive:   meta.GetFlags().GetRosenpassPermissive(),
			ServerSSHAllowed:      meta.GetFlags().GetServerSSHAllowed(),
			RemoteJobsAllowed:     meta.GetFlags().GetRemoteJobsAllowed(),
			ServerVNCAllowed:      meta.GetFlags().GetServerVNCAllowed(),
			DisableClientRoutes:   meta.GetFlags().GetDisableClientRoutes(),
			DisableServerRoutes:   meta.GetFlags().GetDisableServerRoutes(),
			DisableDNS:            meta.GetFlags().GetDisableDNS(),
			DisableFirewall:       meta.GetFlags().GetDisableFirewall(),
			BlockLANAccess:        meta.GetFlags().GetBlockLANAccess(),
			BlockInbound:          meta.GetFlags().GetBlockInbound(),
			LazyConnectionEnabled: meta.GetFlags().GetLazyConnectionEnabled(),
			DisableIPv6:           meta.GetFlags().GetDisableIPv6(),
			PQMLKEMEnabled:        meta.GetFlags().GetPqMlkemEnabled(),
			PQMLKEMStrict:         meta.GetFlags().GetPqMlkemStrict(),
		},
		Files:              files,
		Capabilities:       capabilitiesToInt32(meta.GetCapabilities()),
		SyncMessageVersion: int(meta.GetSyncMessageVersion()),
	}
}

// cleanClientString removes NUL bytes and invalid UTF-8 from a client-reported string, which Postgres rejects in text columns.
func cleanClientString(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
}

func capabilitiesToInt32(caps []proto.PeerCapability) []int32 {
	result := make([]int32, len(caps))
	for i, c := range caps {
		result[i] = int32(c)
	}
	return result
}

func (s *Server) parseRequest(ctx context.Context, req *proto.EncryptedMessage, parsed pb.Message) (wgtypes.Key, error) {
	peerKey, err := wgtypes.ParseKey(req.GetWgPubKey())
	if err != nil {
		log.WithContext(ctx).Warnf("error while parsing peer's WireGuard public key %s.", req.WgPubKey)
		return wgtypes.Key{}, status.Errorf(codes.InvalidArgument, "provided wgPubKey %s is invalid", req.WgPubKey)
	}

	key, err := s.secretsManager.GetWGKey()
	if err != nil {
		return wgtypes.Key{}, status.Errorf(codes.Internal, "failed processing request")
	}

	err = encryption.DecryptMessage(peerKey, key, req.Body, parsed)
	if err != nil {
		return wgtypes.Key{}, status.Errorf(codes.InvalidArgument, "invalid request message")
	}

	return peerKey, nil
}

// Login admits one protected operation or checks a key-preserving reconnect.
func (s *Server) Login(ctx context.Context, req *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	reqStart := time.Now()
	realIP := getRealIP(ctx)
	sRealIP := realIP.String()

	loginReq := &proto.LoginRequest{}
	peerKey, err := s.parseRequest(ctx, req, loginReq)
	if err != nil {
		return nil, err
	}

	peerMeta := extractPeerMeta(ctx, loginReq.GetMeta())
	peerMeta.Certificates = s.verifiedCertificates(ctx, peerKey, loginReq.GetMeta().GetCertificateProofs())
	metahashed := metaHash(peerMeta)
	allowed, err := s.loginFilter.allowLoginContext(ctx, peerKey.String(), metahashed)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	if !allowed {
		if s.logBlockedPeers {
			log.WithContext(ctx).Tracef("peer %s with meta hash %d is blocked from login", peerKey.String(), metahashed)
		}
		if s.appMetrics != nil {
			s.appMetrics.GRPCMetrics().CountLoginRequestBlocked()
		}
		if s.blockPeersWithSameConfig || s.loginFilter.shared != nil {
			return nil, mapError(ctx, internalStatus.ErrPeerAlreadyLoggedIn)
		}
	}

	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountLoginRequest()
	}

	//nolint
	ctx = context.WithValue(ctx, nbContext.PeerIDKey, peerKey.String())
	accountID, err := s.accountManager.GetAccountIDForPeerKey(ctx, peerKey.String())
	accountKnown := err == nil
	if err != nil {
		if reason, ok := internalStatus.FromError(err); !ok || reason.Type() != internalStatus.NotFound {
			return nil, unavailablePeer()
		}
		accountID = "UNKNOWN"
	}
	//nolint
	ctx = context.WithValue(ctx, nbContext.AccountIDKey, accountID)

	log.WithContext(ctx).Debugf("Login request from peer [%s] [%s]", req.WgPubKey, sRealIP)

	if loginReq.GetMeta() == nil {
		msg := status.Errorf(codes.FailedPrecondition,
			"peer system meta has to be provided to log in. Peer %s, remote addr %s", peerKey.String(), realIP)
		log.WithContext(ctx).Warn(msg)
		return nil, msg
	}

	if !s.protocolAllowed(loginReq.IdentityProtocol) {
		return nil, status.Error(codes.FailedPrecondition, "unsupported identity protocol")
	}
	if loginReq.SetupKey != "" || string(loginReq.GetPeerKeys().GetWgPubKey()) != peerKey.String() {
		return nil, refusedPeer("peer-key")
	}
	var claim *authority.Claim
	var userID string
	manager, ok := s.authManager.(auth.PeerManager)
	if !ok {
		return nil, deniedPeer()
	}
	browser, err := manager.Authority().Browser(ctx, peerKey.String())
	if err != nil {
		return nil, peerAuthorityError(err)
	}
	switch {
	case browser:
		if !accountKnown || loginReq.JwtToken == "" || loginReq.OperationId != "" || peerMeta.GoOS != "js" || len(loginReq.GetDnsLabels()) > 0 {
			return nil, deniedPeer()
		}
		user, t, e := manager.ValidateAndParseToken(ctx, loginReq.JwtToken)
		loginReq.JwtToken = ""
		if e != nil {
			return nil, deniedPeer()
		}
		user, e = manager.EnsureUserAccessByJWTGroups(ctx, user, t)
		if e != nil || manager.Authority().AdmitBrowser(ctx, user, peerKey.String(), loginAuthPubKey(loginReq),
			cleanClientString(string(loginReq.GetPeerKeys().GetSshPubKey()))) != nil {
			return nil, deniedPeer()
		}
		ctx = authority.WithReconnect(ctx, manager.Authority())
	case loginReq.JwtToken != "":
		token := loginReq.JwtToken
		loginReq.JwtToken = ""
		claim, userID, err = s.admit(ctx, peerKey.String(), token, loginReq.OperationId, "register", loginReq)
		if err != nil {
			return nil, err
		}
		ctx = claim.WithContext(ctx)
	default:
		if loginReq.OperationId != "" || !accountKnown {
			return nil, deniedPeer()
		}
		if _, err = s.liveLease(ctx, peerKey.String()); err != nil {
			return nil, err
		}
		ctx = authority.WithReconnect(ctx, s.authManager.(auth.PeerManager).Authority())
	}

	var sshKey []byte
	if loginReq.GetPeerKeys() != nil {
		sshKey = loginReq.GetPeerKeys().GetSshPubKey()
	}

	var settings *types.Settings
	if accountKnown {
		settings, err = s.settingsManager.GetSettings(ctx, accountID, activity.SystemInitiator)
		if err != nil {
			log.WithContext(ctx).Warnf("failed getting settings for peer %s: %s", peerKey, err)
			return nil, status.Errorf(codes.Internal, "failed logging in peer")
		}
	}

	peer, network, postureChecks, enableSSH, err := s.accountManager.LoginPeer(ctx, types.PeerLogin{
		WireGuardPubKey: peerKey.String(),
		SSHKey:          cleanClientString(string(sshKey)),
		AuthPubKey:      loginAuthPubKey(loginReq),
		Meta:            peerMeta,
		UserID:          userID,
		SetupKey:        loginReq.GetSetupKey(),
		ConnectionIP:    realIP,
		ExtraDNSLabels:  loginReq.GetDnsLabels(),
		Settings:        settings,
	})
	if err != nil {
		if errors.Is(err, internalStatus.ErrNoAuthMethodProvided) {
			log.WithContext(ctx).Tracef("failed logging in peer %s: %s", peerKey, err)
		} else {
			log.WithContext(ctx).Warnf("failed logging in peer %s: %s", peerKey, err)
		}
		return nil, mapError(ctx, err)
	}

	if claim != nil {
		if err := claim.Commit(ctx, peer.ID); err != nil {
			return nil, peerAuthorityError(err)
		}
	}
	loginResp, err := s.prepareLoginResponse(ctx, peer, network, postureChecks, enableSSH, settings)
	if err != nil {
		log.WithContext(ctx).Warnf("failed preparing login response for peer %s: %s", peerKey, err)
		return nil, status.Errorf(codes.Internal, "failed logging in peer")
	}

	key, err := s.secretsManager.GetWGKey()
	if err != nil {
		log.WithContext(ctx).Warnf("failed getting server's WireGuard private key: %s", err)
		return nil, status.Errorf(codes.Internal, "failed logging in peer")
	}

	// Renewal is tracked by the sync stream that follows, on whichever instance it lands.
	deadline, err := s.liveLease(ctx, peerKey.String())
	if err != nil {
		return nil, err
	}
	loginResp.SessionExpiresAt = encodeSessionExpiresAt(deadline)
	if !browser {
		loginResp.EndpointPolicy = s.endpointPolicy()
	} else if browserOrigin(s.config.Identity, loginResp.NetbranchConfig) != nil {
		return nil, deniedPeer()
	}
	rules, err := manager.Authority().HostRules(ctx, peerKey.String())
	if err != nil {
		return nil, peerAuthorityError(err)
	}
	loginResp.PeerConfig.SshConfig, err = projectHostRules(s.config.Identity, rules, nil)
	if err != nil {
		return nil, err
	}
	loginResp.PolicyExpiresAt, err = s.policyHorizon(ctx, peerKey.String())
	if err != nil {
		return nil, err
	}
	stampCertificateChallenges(loginResp.Checks, s.challenger, peerKey)
	encryptedResp, err := encryption.EncryptMessage(peerKey, key, loginResp)
	if err != nil {
		log.WithContext(ctx).Warnf("failed encrypting peer %s message", peer.ID)
		return nil, status.Errorf(codes.Internal, "failed logging in peer")
	}

	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountLoginRequestDuration(time.Since(reqStart), accountID)
	}
	log.WithContext(ctx).Debugf("Login took %s", time.Since(reqStart))

	return &proto.EncryptedMessage{
		WgPubKey: key.PublicKey().String(),
		Body:     encryptedResp,
	}, nil
}

// ExtendAuthSession refreshes the peer's SSO session expiry deadline using a
// fresh JWT. The same JWT validation pipeline as Login is used. The tunnel
// stays up; no network map sync is performed. The new deadline is returned
// in ExtendAuthSessionResponse.SessionExpiresAt.
func (s *Server) ExtendAuthSession(ctx context.Context, req *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	extendReq := &proto.ExtendAuthSessionRequest{}
	peerKey, err := s.parseRequest(ctx, req, extendReq)
	if err != nil {
		return nil, err
	}

	//nolint
	ctx = context.WithValue(ctx, nbContext.PeerIDKey, peerKey.String())
	if accountID, accErr := s.accountManager.GetAccountIDForPeerKey(ctx, peerKey.String()); accErr == nil {
		//nolint
		ctx = context.WithValue(ctx, nbContext.AccountIDKey, accountID)
	}

	if !s.protocolAllowed(extendReq.IdentityProtocol) {
		return nil, status.Error(codes.FailedPrecondition, "unsupported identity protocol")
	}
	token := extendReq.JwtToken
	extendReq.JwtToken = ""
	claim, userID, err := s.admit(ctx, peerKey.String(), token, extendReq.OperationId, "extend", extendReq)
	if err != nil {
		return nil, err
	}
	peer, err := s.accountManager.GetStore().GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, peerKey.String())
	if err != nil || peer.UserID != userID {
		return nil, deniedPeer()
	}
	if !claim.Committed {
		if _, err := s.accountManager.ExtendPeerSession(claim.WithContext(ctx), peerKey.String(), userID); err != nil {
			return nil, mapError(ctx, err)
		}
	}
	if err := claim.Commit(ctx, peer.ID); err != nil {
		return nil, peerAuthorityError(err)
	}
	deadline, err := s.liveLease(ctx, peerKey.String())
	if err != nil {
		return nil, err
	}
	policy, err := s.policyHorizon(ctx, peerKey.String())
	if err != nil {
		return nil, err
	}
	resp := &proto.ExtendAuthSessionResponse{PolicyExpiresAt: policy,
		SessionExpiresAt: encodeSessionExpiresAt(deadline),
	}

	wgKey, err := s.secretsManager.GetWGKey()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed processing request")
	}
	encrypted, err := encryption.EncryptMessage(peerKey, wgKey, resp)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed encrypting response")
	}
	return &proto.EncryptedMessage{
		WgPubKey: wgKey.PublicKey().String(),
		Body:     encrypted,
	}, nil
}

func (s *Server) prepareLoginResponse(ctx context.Context, peer *nbpeer.Peer, network *types.Network, postureChecks []*nmdata.PostureChecks, enableSSH bool, settings *types.Settings) (*proto.LoginResponse, error) {
	var err error
	authToken, err := s.relayCredentials(ctx, peer)
	if err != nil {
		return nil, err
	}

	if settings == nil {
		settings, err = s.settingsManager.GetSettings(ctx, peer.AccountID, activity.SystemInitiator)
		if err != nil {
			log.WithContext(ctx).Warnf("failed getting settings for peer %s: %s", peer.Key, err)
			return nil, status.Errorf(codes.Internal, "failed getting settings")
		}
	}

	// if peer has reached this point then it has logged in
	loginResp := &proto.LoginResponse{
		NetbranchConfig: toNetbranchConfig(s.config, nil, nil, nil, types.TwinAccountSettings(settings)),
		PeerConfig:      toPeerConfig(types.TwinPeer(peer), types.TwinNetwork(network), s.networkMapController.GetDNSDomain(settings), types.TwinAccountSettings(settings), s.config.HttpConfig, s.config.DeviceAuthorizationFlow, enableSSH, false),
		Checks:          toProtocolChecks(ctx, postureChecks),
	}
	setAuthToken(loginResp.NetbranchConfig, authToken)

	// settings is always non-nil here, so we never emit nil — encoder returns
	// either a valid deadline or the explicit-zero "disabled" sentinel.
	loginResp.SessionExpiresAt = encodeSessionExpiresAt(
		peer.SessionExpiresAt(settings.PeerLoginExpirationEnabled, settings.PeerLoginExpiration),
	)

	return loginResp, nil
}

func (s *Server) IsHealthy(ctx context.Context, req *proto.Empty) (*proto.Empty, error) {
	return &proto.Empty{}, nil
}

// sendInitialSync sends initial proto.SyncResponse to the peer requesting synchronization
func (s *Server) sendInitialSync(ctx context.Context, peerKey wgtypes.Key, peer *nbpeer.Peer, networkMap *types.NetworkMap, postureChecks []*nmdata.PostureChecks, srv proto.ManagementService_SyncServer, dnsFwdPort int64, settings *types.Settings, onChallengeStamped func(), ownerCheck syncSessionCheck, endpointStream *endpointSession) (*proto.SyncResponse, error) {
	var err error
	var turnToken *Token

	if s.config.TURNConfig != nil && s.config.TURNConfig.TimeBasedCredentials {
		turnToken, err = s.secretsManager.GenerateTurnToken()
		if err != nil {
			log.Errorf("failed generating TURN token: %v", err)
		}
	}

	authToken, err := s.relayCredentials(ctx, peer)
	if err != nil {
		return nil, err
	}

	peerGroups, err := s.accountManager.GetStore().GetPeerGroupIDs(ctx, store.LockingStrengthNone, peer.AccountID, peer.ID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to get peer groups %s", err)
	}

	dnsName := s.networkMapController.GetDNSDomain(settings)

	var plainResp *proto.SyncResponse

	commonSyncMessageVersion := grpc.HighestCommonSyncMessageVersion(
		s.perAccountOrGlobalSyncMessageVersions(peer.AccountID),
		grpc.SyncMessageVersionFromConfig(&peer.Meta.SyncMessageVersion))

	log.WithContext(ctx).
		WithFields(log.Fields{
			"sync_message_version":        commonSyncMessageVersion,
			"server_sync_message_version": s.perAccountOrGlobalSyncMessageVersions(peer.AccountID),
			"peer_sync_message_version":   grpc.SyncMessageVersionFromConfig(&peer.Meta.SyncMessageVersion),
		}).Debug("common highest sync message version")

	if commonSyncMessageVersion == grpc.ComponentNetworkMap {
		// Capable peer: discard the legacy NetworkMap that SyncAndMarkPeer
		// computed and recompute the raw components instead. This wastes one
		// Calculate() call per initial-sync — the component-based wire
		// format is what the peer actually consumes. The streaming path
		// (network_map.Controller.UpdateAccountPeers) skips this duplication
		// because it dispatches by capability before computing.
		//
		// TODO: refactor SyncPeer / SyncAndMarkPeer / their mocks + manager
		// interfaces to return the components shape so the initial-sync path
		// stops doing duplicate work. Deferred until the client-side
		// decoder lands and there's a real deployment of capability=3 peers
		// worth optimizing for.
		freshPeer, components, freshPostureChecks, freshDnsFwdPort, err := s.networkMapController.GetValidatedPeerWithComponents(ctx, false, peer.AccountID, peer)
		if err != nil {
			log.WithContext(ctx).Errorf("failed to build components for peer %s on initial sync: %v", peer.ID, err)
			return nil, status.Errorf(codes.Internal, "failed to build initial sync envelope")
		}
		plainResp = ToComponentSyncResponse(ctx, s.config, s.config.HttpConfig, s.config.DeviceAuthorizationFlow, types.TwinPeer(freshPeer), turnToken, nil, components, dnsName, freshPostureChecks, types.TwinAccountSettings(settings), settings.Extra, peerGroups, freshDnsFwdPort)
	} else {
		plainResp = ToSyncResponse(ctx, s.config, s.config.HttpConfig, s.config.DeviceAuthorizationFlow, types.TwinPeer(peer), turnToken, nil, networkMap, dnsName, postureChecks, nil, types.TwinAccountSettings(settings), settings.Extra, peerGroups, dnsFwdPort)
	}

	deadline, err := s.liveLease(ctx, peerKey.String())
	if err != nil {
		return nil, err
	}
	plainResp.SessionExpiresAt = encodeSessionExpiresAt(deadline)
	if s.requiresPolicy() {
		serial, ok := mapRevision(plainResp)
		if !ok {
			return nil, deniedPeer()
		}
		plainResp.PolicyExpiresAt, err = s.mapHorizon(ctx, peerKey.String(), serial)
	}
	if err != nil {
		return nil, err
	}
	if e := endpointStream.issue(ctx, peerKey.String(), plainResp); e != nil {
		return nil, e
	}
	setAuthToken(plainResp.NetbranchConfig, authToken)

	key, err := s.secretsManager.GetWGKey()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed getting server key")
	}

	if stampCertificateChallenges(plainResp.Checks, s.challenger, peerKey) {
		onChallengeStamped()
	}
	encryptedResp, err := encryption.EncryptMessage(peerKey, key, plainResp)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "error handling request")
	}

	err = ownerCheck.send(ctx, func() error {
		if s.requiresPolicy() {
			serial, ok := mapRevision(plainResp)
			current, e := s.mapHorizon(ctx, peerKey.String(), serial)
			if e != nil {
				return e
			}
			if !ok {
				return deniedPeer()
			}
			if current < plainResp.PolicyExpiresAt || plainResp.PolicyExpiresAt <= time.Now().Unix() {
				return unavailablePeer()
			}
		}
		return srv.Send(&proto.EncryptedMessage{
			WgPubKey: key.PublicKey().String(),
			Body:     encryptedResp,
		})
	})

	if err != nil {
		log.WithContext(ctx).Errorf("failed sending SyncResponse %v", err)
		if _, ok := status.FromError(err); ok && ownerCheck != nil {
			return nil, err
		}
		return nil, status.Errorf(codes.Internal, "error handling request")
	}

	return plainResp, nil
}

func (s *Server) perAccountOrGlobalSyncMessageVersions(accountId string) grpc.SyncMessageVersion {
	if version, ok := s.config.PerAccountHighestSupportedSyncMessageVersion[accountId]; ok {
		return grpc.SyncMessageVersionFromConfig(&version)
	}
	return grpc.SyncMessageVersionFromConfig(s.config.HighestSupportedSyncMessageVersion)
}

func (s *Server) SyncMeta(ctx context.Context, req *proto.EncryptedMessage) (*proto.Empty, error) {
	realIP := getRealIP(ctx)
	log.WithContext(ctx).Debugf("Sync meta request from peer [%s] [%s]", req.WgPubKey, realIP.String())

	syncMetaReq := &proto.SyncMetaRequest{}
	peerKey, err := s.parseRequest(ctx, req, syncMetaReq)
	if err != nil {
		return nil, err
	}

	if _, err := s.liveLease(ctx, peerKey.String()); err != nil {
		return nil, err
	}
	if syncMetaReq.Applied != nil {
		return s.applied(ctx, peerKey.String(), syncMetaReq)
	}
	if syncMetaReq.GetMeta() == nil {
		msg := status.Errorf(codes.FailedPrecondition,
			"peer system meta has to be provided on sync. Peer %s, remote addr %s", peerKey.String(), realIP)
		log.WithContext(ctx).Warn(msg)
		return nil, msg
	}

	peerMeta := extractPeerMeta(ctx, syncMetaReq.GetMeta())
	peerMeta.Certificates = s.verifiedCertificates(ctx, peerKey, syncMetaReq.GetMeta().GetCertificateProofs())
	err = s.accountManager.SyncPeerMeta(ctx, peerKey.String(), peerMeta, realIP)
	if err != nil {
		return nil, mapError(ctx, err)
	}

	return &proto.Empty{}, nil
}

func (s *Server) Logout(ctx context.Context, req *proto.EncryptedMessage) (*proto.Empty, error) {
	log.WithContext(ctx).Debugf("Logout request from peer [%s]", req.WgPubKey)

	empty := &proto.Empty{}
	peerKey, err := s.parseRequest(ctx, req, empty)
	if err != nil {
		return nil, err
	}

	peer, err := s.accountManager.GetStore().GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, peerKey.String())
	if err != nil {
		log.WithContext(ctx).Debugf("peer %s is not registered for logout", peerKey.String())
		// TODO: consider idempotency
		return nil, mapError(ctx, err)
	}

	//nolint:staticcheck
	ctx = context.WithValue(ctx, nbContext.PeerIDKey, peer.ID)
	//nolint:staticcheck
	ctx = context.WithValue(ctx, nbContext.AccountIDKey, peer.AccountID)

	m, ok := s.authManager.(auth.PeerManager)
	if !ok || m.Authority().Withdraw(ctx, peerKey.String()) != nil {
		return nil, deniedPeer()
	}
	// Preserve the binding and peer keys so that logout cannot release ownership.
	return &proto.Empty{}, nil
}

// toProtocolChecks converts posture checks to protocol checks.
func toProtocolChecks(ctx context.Context, postureChecks []*nmdata.PostureChecks) []*proto.Checks {
	protoChecks := make([]*proto.Checks, 0, len(postureChecks))
	for _, postureCheck := range postureChecks {
		check := toProtocolCheck(postureCheck)
		if check != nil {
			protoChecks = append(protoChecks, check)
		}
	}

	return protoChecks
}

// toProtocolCheck converts posture checks to a proto.Checks.
func toProtocolCheck(postureCheck *nmdata.PostureChecks) *proto.Checks {
	protoCheck := &proto.Checks{}

	if check := postureCheck.Checks.ProcessCheck; check != nil {
		for _, process := range check.Processes {
			if process.LinuxPath != "" {
				protoCheck.Files = append(protoCheck.Files, process.LinuxPath)
			}
			if process.MacPath != "" {
				protoCheck.Files = append(protoCheck.Files, process.MacPath)
			}
			if process.WindowsPath != "" {
				protoCheck.Files = append(protoCheck.Files, process.WindowsPath)
			}
		}
	}

	if check := postureCheck.Checks.CertificateCheck; check != nil {
		protoCheck.CertificateChallenge = &proto.CertificateChallenge{CaCertificates: check.CACertificates}
	}

	if len(protoCheck.Files) == 0 && protoCheck.CertificateChallenge == nil {
		return nil
	}

	return protoCheck
}
