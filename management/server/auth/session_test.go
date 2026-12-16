package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbcache "github.com/bitwisexornot/netbranch/management/server/cache"
)

func newTestSessionStore(t *testing.T) *SessionStore {
	t.Helper()
	cacheStore, err := nbcache.NewStore(context.Background(), time.Hour, time.Hour, 100)
	require.NoError(t, err)
	return NewSessionStore(cacheStore)
}

func TestSessionStore_FirstRegisterSucceeds(t *testing.T) {
	s := newTestSessionStore(t)
	ctx := context.Background()

	require.NoError(t, s.RegisterReceipt(ctx, receiptDigest("token"), receiptDigest("intent"), time.Now().Add(time.Hour)))
}

func TestSessionStore_RegisterSameTokenTwiceIsRejected(t *testing.T) {
	s := newTestSessionStore(t)
	ctx := context.Background()
	token := "token"
	exp := time.Now().Add(time.Hour)

	require.NoError(t, s.RegisterReceipt(ctx, receiptDigest(token), receiptDigest("intent"), exp))

	err := s.RegisterReceipt(ctx, receiptDigest(token), receiptDigest("intent"), exp)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrTokenAlreadyUsed)
}

func TestSessionStore_ConcurrentRegistrationAllowsOneCaller(t *testing.T) {
	s := newTestSessionStore(t)
	ctx := context.Background()
	const attempts = 100

	start := make(chan struct{})
	results := make(chan error, attempts)
	for range attempts {
		go func() {
			<-start
			results <- s.RegisterReceipt(ctx, receiptDigest("token"), receiptDigest("intent"), time.Now().Add(time.Hour))
		}()
	}
	close(start)

	succeeded := 0
	alreadyUsed := 0
	for range attempts {
		err := <-results
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrTokenAlreadyUsed):
			alreadyUsed++
		default:
			require.NoError(t, err, "concurrent registration returned an unexpected error")
		}
	}

	assert.Equal(t, 1, succeeded, "exactly one concurrent caller should register the token")
	assert.Equal(t, attempts-1, alreadyUsed, "every other caller should be rejected as already used")
}

func TestSessionStore_RegisterDifferentTokensAreIndependent(t *testing.T) {
	s := newTestSessionStore(t)
	ctx := context.Background()
	exp := time.Now().Add(time.Hour)

	require.NoError(t, s.RegisterReceipt(ctx, receiptDigest("tokenA"), receiptDigest("intent"), exp))
	require.NoError(t, s.RegisterReceipt(ctx, receiptDigest("tokenB"), receiptDigest("intent"), exp))
}

func TestSessionStore_RegisterWithPastExpiryIsRejected(t *testing.T) {
	s := newTestSessionStore(t)
	ctx := context.Background()
	token := "token"

	err := s.RegisterReceipt(ctx, receiptDigest(token), receiptDigest("intent"), time.Now().Add(-time.Second))
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrTokenExpired)
}

func TestSessionStore_EntryEvictsAtTTLAndAllowsReRegistration(t *testing.T) {
	s := newTestSessionStore(t)
	ctx := context.Background()
	token := "token"

	require.NoError(t, s.RegisterReceipt(ctx, receiptDigest(token), receiptDigest("intent"), time.Now().Add(50*time.Millisecond)))

	err := s.RegisterReceipt(ctx, receiptDigest(token), receiptDigest("intent"), time.Now().Add(50*time.Millisecond))
	assert.ErrorIs(t, err, ErrTokenAlreadyUsed)

	time.Sleep(120 * time.Millisecond)

	require.NoError(t, s.RegisterReceipt(ctx, receiptDigest(token), receiptDigest("intent"), time.Now().Add(time.Hour)))
}

type failingTokenCache struct {
	err error
}

func (f failingTokenCache) SetNX(context.Context, string, string, time.Duration) (bool, error) {
	return false, f.err
}

func TestSessionStore_CacheErrorIsReturned(t *testing.T) {
	cacheErr := errors.New("cache unavailable")
	s := NewSessionStore(failingTokenCache{err: cacheErr})

	err := s.RegisterReceipt(context.Background(), receiptDigest("token"), receiptDigest("intent"), time.Now().Add(time.Hour))
	require.Error(t, err, "cache failure should be surfaced to the caller")
	assert.ErrorIs(t, err, cacheErr, "cache error should be wrapped, not replaced")
}

func receiptDigest(data string) string {
	h := sha256.Sum256([]byte(data))
	return hex.EncodeToString(h[:])
}
func TestRejectsRawCredential(t *testing.T) {
	s := newTestSessionStore(t)
	require.Error(t, s.RegisterReceipt(t.Context(), "raw", receiptDigest("intent"), time.Now().Add(time.Minute)))
}
