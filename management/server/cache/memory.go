package cache

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/eko/gocache/lib/v4/store"
	gocachestore "github.com/eko/gocache/store/go_cache/v4"
	gocache "github.com/patrickmn/go-cache"
)

type goCacheStore struct {
	store.StoreInterface
	client *gocache.Cache
	mu     sync.Mutex
}

func newMemoryStore(maxTimeout, cleanupInterval time.Duration) Store {
	client := gocache.New(maxTimeout, cleanupInterval)
	return &goCacheStore{
		StoreInterface: gocachestore.NewGoCache(client),
		client:         client,
	}
}

func (s *goCacheStore) SetNX(_ context.Context, key, value string, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Add only returns an error when a non-expired entry already exists.
	if err := s.client.Add(key, value, ttl); err != nil {
		return false, nil //nolint:nilerr
	}
	return true, nil
}

// GetDel reads and removes the value atomically with respect to cache mutations.
func (s *goCacheStore) GetDel(_ context.Context, key string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	value, found := s.client.Get(key)
	if !found {
		return "", false, nil
	}
	str, ok := value.(string)
	if !ok {
		return "", false, fmt.Errorf("cached value is %T, not a string", value)
	}
	s.client.Delete(key)
	return str, true, nil
}

func (s *goCacheStore) CompareAndSwap(_ context.Context, key, previous, value string, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, found := s.client.Get(key); !found || current != previous {
		return false, nil
	}
	s.client.Set(key, value, ttl)
	return true, nil
}

func (s *goCacheStore) CompareAndDelete(_ context.Context, key, previous string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, found := s.client.Get(key); !found || current != previous {
		return false, nil
	}
	s.client.Delete(key)
	return true, nil
}

func (s *goCacheStore) Set(ctx context.Context, key, value any, options ...store.Option) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.StoreInterface.Set(ctx, key, value, options...)
}

func (s *goCacheStore) Delete(ctx context.Context, key any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.StoreInterface.Delete(ctx, key)
}

func (s *goCacheStore) Clear(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.StoreInterface.Clear(ctx)
}

func (s *goCacheStore) Invalidate(ctx context.Context, options ...store.InvalidateOption) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.StoreInterface.Invalidate(ctx, options...)
}
