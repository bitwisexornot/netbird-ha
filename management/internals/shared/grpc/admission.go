// admission.go|management/internals/shared/grpc/admission.go|rev 1.0.0

package grpc

import (
	"context"
	"errors"
	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/management/server/auth"
	"github.com/netbirdio/netbird/management/server/authority"
	rpc "github.com/netbirdio/netbird/shared/management/proto"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"time"
)

func deniedPeer() error { return status.Error(codes.Unauthenticated, "peer authorization required") }

func (s *Server) liveLease(ctx context.Context, key string) (time.Time, error) {
	m, ok := s.authManager.(auth.PeerManager)
	if !ok {
		return time.Time{}, deniedPeer()
	}
	query, cancel := context.WithTimeout(ctx, syncSessionCheckTimeout)
	defer cancel()
	deadline, err := m.Authority().Lease(query, key)
	if err != nil || !time.Now().Before(deadline) {
		return time.Time{}, deniedPeer()
	}
	return deadline, nil
}

// admit binds the exact protected request (after clearing the compact) to
// its idempotency key and single-use token in the shared PostgreSQL store.
func (s *Server) admit(ctx context.Context, key, compact, id, kind string, request proto.Message) (*authority.Claim, string, error) {
	m, ok := s.authManager.(auth.PeerManager)
	if !ok || compact == "" || id == "" {
		return nil, "", deniedPeer()
	}
	user, t, err := m.ValidatePeerToken(ctx, compact)
	if err != nil {
		if errors.Is(err, authority.ErrGroupWithdrawal) {
			if syncErr := s.accountManager.SyncUserJWTGroups(ctx, user); syncErr != nil {
				return nil, "", deniedPeer()
			}
		}
		return nil, "", deniedPeer()
	}
	user, err = m.EnsureUserAccessByJWTGroups(ctx, user, t)
	if err != nil || s.accountManager.SyncUserJWTGroups(ctx, user) != nil {
		return nil, "", deniedPeer()
	}
	intent, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		return nil, "", deniedPeer()
	}
	claim, err := m.Authority().Begin(ctx, user, id, key, kind, intent)
	if err != nil {
		return nil, "", deniedPeer()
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
	if message.IdentityProtocol != 1 {
		return nil, status.Error(codes.FailedPrecondition, "identity protocol 1 required")
	}
	m, ok := s.authManager.(auth.PeerManager)
	if !ok {
		return nil, deniedPeer()
	}
	query, cancel := context.WithTimeout(ctx, syncSessionCheckTimeout)
	defer cancel()
	deadline, err := m.Authority().ReceiptStatus(query, key.String(), message.OperationId, message.Kind)
	if err != nil || !time.Now().Before(deadline) {
		return nil, deniedPeer()
	}
	serverKey, err := s.secretsManager.GetWGKey()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "receipt unavailable")
	}
	body, err := encryption.EncryptMessage(key, serverKey, &rpc.ReceiptStatusResponse{Committed: true, SessionExpiresAt: encodeSessionExpiresAt(deadline)})
	if err != nil {
		return nil, status.Error(codes.Internal, "receipt unavailable")
	}
	return &rpc.EncryptedMessage{WgPubKey: serverKey.PublicKey().String(), Body: body}, nil
}
