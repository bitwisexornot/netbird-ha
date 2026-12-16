// native_handoff.go | client/server/native_handoff.go | rev 4.0.0
package server

import (
	"context"
	"crypto/sha256"

	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"os"
	"time"

	"github.com/bitwisexornot/netbranch/client/internal/auth"
	"github.com/bitwisexornot/netbranch/client/internal/ipcauth"
	"github.com/bitwisexornot/netbranch/client/internal/portal"
	"github.com/bitwisexornot/netbranch/client/internal/profilemanager"
	"github.com/bitwisexornot/netbranch/client/proto"
	"github.com/bitwisexornot/netbranch/client/system"
)

const handoffTTL = 2 * time.Minute

type nativeHandoff struct {
	handle, origin string
	owner          ipcauth.Identity
	fingerprint    [32]byte
	profile        profilemanager.ID
	expires        time.Time
	extend         bool
}

var errHandoff = gstatus.Error(codes.PermissionDenied, "native enrollment operation unavailable, expired or owned by another caller")

func ownsProfile(cfg *profilemanager.Config, id ipcauth.Identity) bool {
	if cfg == nil || cfg.ManagementURL == nil || !id.Known() || id.PID != 0 && int(id.PID) == os.Getpid() || len(cfg.Owners) != 1 || ipcauth.ProfileOwnershipDisabled() {
		return false
	}
	return cfg.Owners[0] == ipcauth.OwnerPrincipalForIdentity(id)
}

func (s *Server) startHandoff(ctx context.Context, extend bool) (*nativeHandoff, error) {
	id, err := directCaller(ctx)
	if err != nil {
		return nil, err
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if !id.SameConnection(id) || !ownsProfile(s.config, id) {
		return nil, errHandoff
	}
	active, err := s.profileManager.GetActiveProfileState()
	if err != nil || active == nil {
		return nil, errHandoff
	}
	if extend && (s.connectClient == nil || s.connectClient.Engine() == nil) {
		return nil, gstatus.Error(codes.FailedPrecondition, "no active peer session")
	}
	origin := s.config.ManagementURL.String()
	if _, err := portal.Load(ctx, origin); err != nil {
		return nil, gstatus.Error(codes.FailedPrecondition, portal.ErrSite.Error())
	}
	digest, err := portal.PeerDigest(s.config.PrivateKey)
	if err != nil {
		return nil, errHandoff
	}
	s.clearPendingAuthFlows()
	expires := time.Now().Add(handoffTTL)
	s.pending = &nativeHandoff{owner: id, profile: active.ID, origin: origin, handle: portal.NewHandoff(extend, expires, digest), fingerprint: sha256.Sum256([]byte(s.config.PrivateKey)), expires: expires, extend: extend}
	return s.pending, nil
}

func (h *nativeHandoff) allows(id ipcauth.Identity, handle string, extend bool, now time.Time) bool {
	return h != nil && id.Known() && h.owner.SameUser(id) && id.PID == h.owner.PID && h.handle == handle && h.extend == extend && now.Before(h.expires)
}

// Consume exactly once before validating the capability or contacting Management.
// Hold a snapshot of the profile and engine so an in-flight account switch can
// cancel the operation but can never redirect the capability to a new profile.
func (s *Server) consume(ctx context.Context, handle, raw, hostname string, extend bool) (time.Time, error) {
	id, err := directCaller(ctx)
	if err != nil {
		return time.Time{}, err
	}
	s.mutex.Lock()
	h := s.pending
	if !h.allows(id, handle, extend, time.Now()) || !h.owner.SameConnection(id) || !ownsProfile(s.config, id) {
		s.mutex.Unlock()
		return time.Time{}, errHandoff
	}
	s.pending = nil
	active, err := s.profileManager.GetActiveProfileState()
	cfg := *s.config
	cc := s.connectClient
	if err != nil || active == nil || active.ID != h.profile || cfg.ManagementURL.String() != h.origin || sha256.Sum256([]byte(cfg.PrivateKey)) != h.fingerprint || len(raw) == 0 || len(raw) > 24*1024 {
		s.mutex.Unlock()
		return time.Time{}, errHandoff
	}
	ctx, cancel := context.WithDeadline(ctx, h.expires)
	defer cancel()
	s.handoffCancel = cancel
	s.mutex.Unlock()
	if extend {
		if cc == nil {
			return time.Time{}, errHandoff
		}
		engine := cc.Engine()
		if engine == nil {
			return time.Time{}, errHandoff
		}
		site, err := portal.Load(ctx, h.origin)
		if err != nil {
			return time.Time{}, errHandoff
		}
		claims, err := site.VerifyPeer(ctx, raw, cfg.PrivateKey)
		if err != nil {
			return time.Time{}, errHandoff
		}
		if ctx.Err() != nil {
			return time.Time{}, errHandoff
		}
		return engine.ExtendAuthSession(site.OperationContext(ctx, claims.ExpiresAt), raw)
	}
	if hostname != "" {
		ctx = context.WithValue(ctx, system.DeviceNameCtxKey, hostname)
	}
	client, err := auth.NewAuth(ctx, cfg.PrivateKey, cfg.ManagementURL, &cfg)
	if err != nil {
		return time.Time{}, err
	}
	defer client.Close()
	err, _ = client.Login(ctx, "", raw)
	if ctx.Err() != nil {
		return time.Time{}, gstatus.Error(codes.Aborted, "enrollment outcome unknown, reconcile before retrying")
	}
	return time.Time{}, err
}

func (s *Server) WaitSSOLogin(ctx context.Context, msg *proto.WaitSSOLoginRequest) (*proto.WaitSSOLoginResponse, error) {
	_, err := s.consume(ctx, msg.GetUserCode(), msg.GetAccessToken(), msg.GetHostname(), false)
	if err != nil {
		return nil, err
	}
	return &proto.WaitSSOLoginResponse{}, nil
}

func (s *Server) RequestExtendAuthSession(ctx context.Context, _ *proto.RequestExtendAuthSessionRequest) (*proto.RequestExtendAuthSessionResponse, error) {
	h, err := s.startHandoff(ctx, true)
	if err != nil {
		return nil, err
	}
	return &proto.RequestExtendAuthSessionResponse{Operation: h.handle, ManagementOrigin: h.origin, ExpiresIn: int64(handoffTTL.Seconds())}, nil
}
func (s *Server) WaitExtendAuthSession(ctx context.Context, msg *proto.WaitExtendAuthSessionRequest) (*proto.WaitExtendAuthSessionResponse, error) {
	expires, err := s.consume(ctx, msg.GetOperation(), msg.GetAccessToken(), "", true)
	if err != nil {
		return nil, err
	}
	if !expires.After(time.Now()) {
		return nil, errHandoff
	}
	return &proto.WaitExtendAuthSessionResponse{SessionExpiresAt: timestamppb.New(expires)}, nil
}

// Only a kernel-authenticated direct connection may transfer a proof.
func directCaller(ctx context.Context) (ipcauth.Identity, error) {
	id, ok := ipcauth.IdentityFromContext(ctx)
	if !ok || !id.Known() || int(id.PID) == os.Getpid() {
		return ipcauth.Identity{}, errHandoff
	}
	caller, err := callerIdentity(ctx)
	if err != nil || !id.SameUser(caller) || id.PID != caller.PID {
		return ipcauth.Identity{}, errHandoff
	}
	return id, nil
}
