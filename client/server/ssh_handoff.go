// ssh_handoff.go|client/server/ssh_handoff.go|rev 4.1.0
package server

import (
	"context"
	"crypto/sha256"
	"runtime"
	"time"

	"github.com/google/uuid"

	"github.com/bitwisexornot/netbranch/client/internal/portal"
	"github.com/bitwisexornot/netbranch/client/proto"
)

// SSH has no enrollment side effects. Bind its one-use operation separately
// from the CLI handoff, to the active profile owner and the same IPC channel.
func (s *Server) RequestJWTAuth(ctx context.Context, req *proto.RequestJWTAuthRequest) (*proto.RequestJWTAuthResponse, error) {
	id, err := directCaller(ctx)
	if err != nil || runtime.GOOS != "linux" || req == nil || len(req.ProtoReflect().GetUnknown()) != 0 {
		return nil, errHandoff
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if !id.SameConnection(id) || !ownsProfile(s.config, id) || s.connectClient == nil || s.connectClient.Engine() == nil {
		return nil, errHandoff
	}
	active, err := s.profileManager.GetActiveProfileState()
	if err != nil || active == nil {
		return nil, errHandoff
	}
	origin := s.config.ManagementURL.String()
	if _, err = portal.Load(ctx, origin); err != nil {
		return nil, errHandoff
	}
	h := &nativeHandoff{handle: uuid.NewString(), origin: origin, owner: id, profile: active.ID,
		fingerprint: sha256.Sum256([]byte(s.config.PrivateKey)), expires: time.Now().Add(handoffTTL)}
	s.pendingSSH = h
	return &proto.RequestJWTAuthResponse{Operation: h.handle, ManagementOrigin: origin, ExpiresIn: int64(handoffTTL.Seconds()), MaxTokenAge: 600}, nil
}

// Only a compact Dashboard token crosses IPC, never the password or factor.
// The token is returned once to the requesting client. It is never cached.
func (s *Server) WaitJWTToken(ctx context.Context, req *proto.WaitJWTTokenRequest) (*proto.WaitJWTTokenResponse, error) {
	id, err := directCaller(ctx)
	if err != nil || req == nil || len(req.ProtoReflect().GetUnknown()) != 0 {
		return nil, errHandoff
	}
	s.mutex.Lock()
	h := s.pendingSSH
	if !h.allows(id, req.GetOperation(), false, time.Now()) || !h.owner.SameConnection(id) || !ownsProfile(s.config, id) || s.connectClient == nil {
		s.mutex.Unlock()
		return nil, errHandoff
	}
	s.pendingSSH = nil
	cc := s.connectClient
	engine := cc.Engine()
	s.mutex.Unlock()
	raw := req.GetDashboardToken()
	if engine == nil || len(raw) == 0 || len(raw) > 7168 {
		return nil, errHandoff
	}
	ctx, cancel := context.WithDeadline(ctx, h.expires)
	defer cancel()
	site, err := portal.Load(ctx, h.origin)
	if err != nil {
		return nil, errHandoff
	}
	u, err := site.VerifyDashboard(ctx, raw)
	if err != nil {
		return nil, errHandoff
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()
	active, err := s.profileManager.GetActiveProfileState()
	ttl := int64(time.Until(u.ExpiresAt).Seconds())
	if ctx.Err() != nil || ttl <= 0 || err != nil || active == nil || active.ID != h.profile || s.connectClient != cc ||
		cc.Engine() != engine || !ownsProfile(s.config, id) || s.config.ManagementURL.String() != h.origin ||
		sha256.Sum256([]byte(s.config.PrivateKey)) != h.fingerprint {
		return nil, errHandoff
	}
	return &proto.WaitJWTTokenResponse{Token: raw, TokenType: "Bearer", ExpiresIn: ttl}, nil
}
