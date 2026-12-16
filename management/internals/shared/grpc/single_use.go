package grpc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/eko/gocache/lib/v4/store"
	log "github.com/sirupsen/logrus"

	nbcache "github.com/bitwisexornot/netbranch/management/server/cache"
)

const authCacheTimeout = 2 * time.Second

// ErrAuthStoreUnavailable indicates that an auth artifact could not be checked
// or consumed. Callers must distinguish it from an expired or already-used key.
var ErrAuthStoreUnavailable = errors.New("authentication cache unavailable")

// SingleUseStore stores short-lived values that can be retrieved only once.
type SingleUseStore struct {
	cache nbcache.Store
	ctx   context.Context
}

// NewSingleUseStore creates a single-use value store over the shared cache.
func NewSingleUseStore(ctx context.Context, cacheStore nbcache.Store) *SingleUseStore {
	return &SingleUseStore{
		cache: cacheStore,
		ctx:   ctx,
	}
}

// Store saves value under key with the given TTL, after which it is evicted.
func (s *SingleUseStore) Store(key, value string, ttl time.Duration) error {
	return s.StoreContext(s.ctx, key, value, ttl)
}

// StoreContext binds issuance to the current request and the cache deadline.
func (s *SingleUseStore) StoreContext(ctx context.Context, key, value string, ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("single-use value TTL must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, authCacheTimeout)
	defer cancel()
	if err := s.cache.Set(ctx, key, value, store.WithExpiration(ttl)); err != nil {
		return ErrAuthStoreUnavailable
	}
	return nil
}

// Generate stores a value under a namespaced random key and returns the random key.
func (s *SingleUseStore) Generate(namespace, value string, ttl time.Duration) (string, error) {
	return s.GenerateContext(s.ctx, namespace, value, ttl)
}

// GenerateContext creates a key bound to the caller's request.
func (s *SingleUseStore) GenerateContext(ctx context.Context, namespace, value string, ttl time.Duration) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate single-use key: %w", err)
	}

	key := base64.RawURLEncoding.EncodeToString(buf)
	if err := s.StoreContext(ctx, singleUseCacheKey(namespace, key), value, ttl); err != nil {
		return "", err
	}
	return key, nil
}

func singleUseCacheKey(namespace, key string) string {
	return namespace + ":" + key
}

// LoadAndDelete retrieves and removes the value for a key.
func (s *SingleUseStore) LoadAndDelete(key string) (string, bool) {
	value, found, err := s.Consume(s.ctx, key)
	if err != nil {
		log.Warnf("failed to consume single-use value: %v", err)
		return "", false
	}
	return value, found
}

// Consume retrieves and removes the value as one bounded cache operation.
func (s *SingleUseStore) Consume(ctx context.Context, key string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, authCacheTimeout)
	defer cancel()
	value, found, err := s.cache.GetDel(ctx, key)
	if err != nil {
		return "", false, ErrAuthStoreUnavailable
	}
	return value, found, nil
}
