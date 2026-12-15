package auth

import (
	"context"
	"crypto/sha256"

	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	usedTokenKeyPrefix = "peer-receipt:v1:"
)

var (
	ErrTokenAlreadyUsed = errors.New("JWT already used")
	ErrTokenExpired     = errors.New("JWT expired")
)

// TokenCache atomically records used JWTs until their expiration.
type TokenCache interface {
	SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error)
}

type SessionStore struct {
	cache TokenCache
}

func NewSessionStore(cacheStore TokenCache) *SessionStore {
	return &SessionStore{cache: cacheStore}
}

// RegisterReceipt publishes a replay hint after the PostgreSQL decision. A
// cache hit cannot distinguish a committed retry from a conflicting intent.
// Only the durable receipt can make that decision.
func (s *SessionStore) RegisterReceipt(ctx context.Context, tokenDigest, intentDigest string, expiresAt time.Time) error {
	ttl := time.Until(expiresAt)
	if ttl <= 0 {
		return ErrTokenExpired
	}
	for _, digest := range []string{tokenDigest, intentDigest} {
		d, err := hex.DecodeString(digest)
		if err != nil || len(d) != sha256.Size || strings.ToLower(digest) != digest {
			return errors.New("invalid receipt digest")
		}
	}
	created, err := s.cache.SetNX(ctx, usedTokenKeyPrefix+tokenDigest, intentDigest, ttl)
	if err != nil {
		return fmt.Errorf("store receipt: %w", err)
	}
	if !created {
		return ErrTokenAlreadyUsed
	}
	return nil
}
