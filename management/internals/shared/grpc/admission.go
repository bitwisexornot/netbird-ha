// admission.go|management/internals/shared/grpc/admission.go|rev 4.0.0

package grpc

import (
	"context"
	"errors"
	"time"

	"github.com/bitwisexornot/netbranch/encryption"
	"github.com/bitwisexornot/netbranch/management/server/auth"
	"github.com/bitwisexornot/netbranch/management/server/authority"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func deniedPeer() error { return status.Error(codes.Unauthenticated, "peer authorization required") }

func unavailablePeer() error {
	return status.Error(codes.Unavailable, "peer authorization unavailable")
}

// A failed check never grants a deadline. Temporary authority errors should
// not mark a client terminally logged out; its existing packet horizon still
// expires on schedule. Only an exact positive check authorizes any refresh.
func peerAuthorityError(err error) error {
	switch {
	case errors.Is(err, authority.ErrUnavailable):
		return unavailablePeer()
	case errors.Is(err, authority.ErrStaleMap):
		return errStaleMap
	default:
		return deniedPeer()
	}
}

// Keep diagnostics on the server. Never include peer keys, user names,
// operation IDs, request contexts, token contents or raw driver errors.
func refusedPeer(check string) error {
	log.WithField("check", check).Warn("peer admission refused")
	return deniedPeer()
}

func (s *Server) liveLease(ctx context.Context, key string) (time.Time, error) {
	m, ok := s.authManager.(auth.PeerManager)
	if !ok {
		return time.Time{}, deniedPeer()
	}
	query, cancel := context.WithTimeout(ctx, syncSessionCheckTimeout)
	defer cancel()
	deadline, err := m.Authority().Lease(query, key)
	if err != nil {
		return time.Time{}, peerAuthorityError(err)
	}
	if !time.Now().Before(deadline) {
		return time.Time{}, deniedPeer()
	}
	return deadline, nil
}

// admit binds the exact protected request (after clearing the compact) to
// its idempotency key and single-use token in the shared PostgreSQL store.
func (s *Server) admit(ctx context.Context, key, compact, id, kind string, request proto.Message) (*authority.Claim, string, error) {
	m, ok := s.authManager.(auth.PeerManager)
	if !ok || compact == "" || id == "" {
		return nil, "", refusedPeer("request")
	}
	user, t, err := m.ValidatePeerToken(ctx, compact, key)
	if err != nil {
		if errors.Is(err, authority.ErrGroupWithdrawal) {
			if syncErr := s.accountManager.SyncUserJWTGroups(ctx, user); syncErr != nil {
				return nil, "", refusedPeer("groups-withdrawal")
			}
		}
		switch {
		case errors.Is(err, authority.ErrEvidence):
			return nil, "", refusedPeer("issuer-generation")
		case errors.Is(err, authority.ErrUnavailable):
			return nil, "", unavailablePeer()
		case errors.Is(err, authority.ErrDenied), errors.Is(err, authority.ErrGroupWithdrawal):
			return nil, "", refusedPeer("principal")
		default:
			return nil, "", refusedPeer("token-verification")
		}
	}
	if digest, e := nbjwt.PeerSHA256(key); e != nil || digest != user.PeerSHA256 {
		return nil, "", refusedPeer("token-peer")
	}
	user, err = m.EnsureUserAccessByJWTGroups(ctx, user, t)
	if err != nil || s.accountManager.SyncUserJWTGroups(ctx, user) != nil {
		return nil, "", refusedPeer("groups")
	}
	intent, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		return nil, "", refusedPeer("intent")
	}
	claim, err := m.Authority().Begin(ctx, user, id, key, kind, intent)
	if err != nil {
		if errors.Is(err, authority.ErrUnavailable) {
			return nil, "", unavailablePeer()
		}
		return nil, "", refusedPeer("reservation")
	}
	if s.sessionStore != nil {
		tokenHash, intentHash := claim.ReceiptDigests()
		cacheCtx, cancel := context.WithTimeout(ctx, syncSessionCheckTimeout)
		defer cancel()
		// PostgreSQL has already checked issuer, audience, JTI, owner, operation
		// and request digest. A lost hint must never give a second permission.
		if err := s.sessionStore.RegisterReceipt(cacheCtx, tokenHash, intentHash, user.ExpiresAt); err != nil && !errors.Is(err, auth.ErrTokenAlreadyUsed) {
			log.WithContext(ctx).Warn("peer receipt cache unavailable, using durable receipt")
		}
	}
	return claim, user.UserId, nil
}

// ReceiptStatus lets the original peer resolve an ambiguous transport failure.
// It never creates or extends a grant. A stale outcome, changed owner, foreign
// key and unknown operation all produce the same unauthenticated response.
func (s *Server) ReceiptStatus(ctx context.Context, req *rpc.EncryptedMessage) (*rpc.EncryptedMessage, error) {
	message := new(rpc.ReceiptStatusRequest)
	key, err := s.parseRequest(ctx, req, message)
	if err != nil {
		return nil, deniedPeer()
	}
	if !s.protocolAllowed(message.IdentityProtocol) {
		return nil, status.Error(codes.FailedPrecondition, "unsupported identity protocol")
	}
	m, ok := s.authManager.(auth.PeerManager)
	if !ok {
		return nil, deniedPeer()
	}
	query, cancel := context.WithTimeout(ctx, syncSessionCheckTimeout)
	defer cancel()
	deadline, err := m.Authority().ReceiptStatus(query, key.String(), message.OperationId, message.Kind)
	if err != nil {
		return nil, peerAuthorityError(err)
	}
	if !time.Now().Before(deadline) {
		return nil, deniedPeer()
	}
	serverKey, err := s.secretsManager.GetWGKey()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "receipt unavailable")
	}
	horizon, err := s.policyHorizon(query, key.String())
	if err != nil {
		return nil, err
	}
	body, err := encryption.EncryptMessage(key, serverKey, &rpc.ReceiptStatusResponse{EndpointPolicy: s.endpointPolicy(), PolicyExpiresAt: horizon, Committed: true, SessionExpiresAt: encodeSessionExpiresAt(deadline)})
	if err != nil {
		return nil, status.Error(codes.Internal, "receipt unavailable")
	}
	return &rpc.EncryptedMessage{WgPubKey: serverKey.PublicKey().String(), Body: body}, nil
}

func (s *Server) requiresPolicy() bool {
	m, ok := s.authManager.(auth.PeerManager)
	return ok && m.Authority() != nil && m.Authority().Version() == 2
}
func (s *Server) protocolAllowed(version uint32) bool {
	return version == 2
}

var errStaleMap = status.Error(codes.Aborted, "network map superseded")

func (s *Server) mapHorizon(ctx context.Context, key string, serial uint64) (int64, error) {
	q, cancel := context.WithTimeout(ctx, syncSessionCheckTimeout)
	defer cancel()
	h, e := s.authManager.(auth.PeerManager).Authority().MapHorizon(q, key, serial)
	if e != nil {
		return 0, peerAuthorityError(e)
	}
	if h <= time.Now().Unix() {
		return 0, unavailablePeer()
	}
	return h, nil
}

func (s *Server) policyHorizon(ctx context.Context, key string) (int64, error) {
	if !s.requiresPolicy() {
		return 0, nil
	}
	q, cancel := context.WithTimeout(ctx, syncSessionCheckTimeout)
	defer cancel()
	end, err := s.authManager.(auth.PeerManager).Authority().PolicyHorizon(q, key)
	if err != nil {
		return 0, peerAuthorityError(err)
	}
	if end <= time.Now().Unix() {
		return 0, unavailablePeer()
	}
	return end, nil
}
