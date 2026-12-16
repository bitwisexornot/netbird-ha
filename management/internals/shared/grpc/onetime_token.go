package grpc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/eko/gocache/lib/v4/store"
	log "github.com/sirupsen/logrus"

	nbcache "github.com/bitwisexornot/netbranch/management/server/cache"
)

type tokenMetadata struct {
	ServiceID string
	AccountID string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// OneTimeTokenStore manages single-use authentication tokens for proxy-to-management RPC.
// It uses the same cache backend as the Management instance.
type OneTimeTokenStore struct {
	cache nbcache.Store
	ctx   context.Context
}

// NewOneTimeTokenStore creates a token store using the provided shared cache store.
func NewOneTimeTokenStore(ctx context.Context, cacheStore nbcache.Store) *OneTimeTokenStore {
	return &OneTimeTokenStore{
		cache: cacheStore,
		ctx:   ctx,
	}
}

// GenerateToken creates a new cryptographically secure one-time token
// with the specified TTL. The token is associated with a specific
// accountID and serviceID for validation purposes.
//
// Returns the generated token string or an error if random generation fails.
func (s *OneTimeTokenStore) GenerateToken(accountID, serviceID string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		return "", errors.New("one-time token TTL must be positive")
	}
	randomBytes := make([]byte, 32)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", fmt.Errorf("failed to generate random token: %w", err)
	}

	token := base64.URLEncoding.EncodeToString(randomBytes)
	hashedToken := hashToken(token)

	now := time.Now()
	metadata := &tokenMetadata{
		ServiceID: serviceID,
		AccountID: accountID,
		ExpiresAt: now.Add(ttl),
		CreatedAt: now,
	}

	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return "", fmt.Errorf("failed to serialize token metadata: %w", err)
	}

	ctx, cancel := context.WithTimeout(s.ctx, authCacheTimeout)
	defer cancel()
	created, err := s.cache.SetNX(ctx, hashedToken, string(metadataJSON), ttl)
	if err != nil {
		return "", ErrAuthStoreUnavailable
	}
	if !created {
		return "", errors.New("already issued one-time token")
	}

	log.Debugf("Generated one-time token for proxy %s in account %s (expires in %s)",
		serviceID, accountID, ttl)

	return token, nil
}

// ValidateAndConsume verifies the token against the provided accountID and
// serviceID, checks expiration, and atomically consumes the verified record.
//
// This method uses constant-time comparison to prevent timing attacks.
//
// Returns nil on success, or an error if:
// - Token doesn't exist
// - Token has expired
// - Account ID doesn't match
// - Reverse proxy ID doesn't match
func (s *OneTimeTokenStore) ValidateAndConsume(token, accountID, serviceID string) error {
	return s.ValidateAndConsumeContext(s.ctx, token, accountID, serviceID)
}

// ValidateAndConsumeContext bounds the cache reads and the atomic delete by ctx.
func (s *OneTimeTokenStore) ValidateAndConsumeContext(ctx context.Context, token, accountID, serviceID string) error {
	hashedToken := hashToken(token)
	ctx, cancel := context.WithTimeout(ctx, authCacheTimeout)
	defer cancel()

	cached, err := s.cache.Get(ctx, hashedToken)
	if err != nil {
		if errors.Is(err, store.NotFound{}) {
			return errors.New("invalid token")
		}
		return ErrAuthStoreUnavailable
	}
	metadataJSON, ok := cached.(string)
	if !ok {
		return ErrAuthStoreUnavailable
	}

	metadata := &tokenMetadata{}
	if err := json.Unmarshal([]byte(metadataJSON), metadata); err != nil {
		return ErrAuthStoreUnavailable
	}

	if !time.Now().Before(metadata.ExpiresAt) {
		return errors.New("token expired")
	}

	if subtle.ConstantTimeCompare([]byte(metadata.AccountID), []byte(accountID)) != 1 {
		return errors.New("account ID mismatch")
	}

	if subtle.ConstantTimeCompare([]byte(metadata.ServiceID), []byte(serviceID)) != 1 {
		return errors.New("service ID mismatch")
	}

	deleted, err := s.cache.CompareAndDelete(ctx, hashedToken, metadataJSON)
	if err != nil {
		return ErrAuthStoreUnavailable
	}
	if !deleted {
		return errors.New("invalid token")
	}

	log.Infof("Token validated and consumed for proxy %s in account %s", serviceID, accountID)

	return nil
}

func hashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}
