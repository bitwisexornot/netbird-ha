// ha_auth_test.go|management/internals/shared/grpc/ha_auth_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package grpc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/management/server/auth"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/testutil"
	sharedauth "github.com/netbirdio/netbird/shared/auth"
)

type loginClaimFunc func(context.Context, string, string, time.Duration) (bool, error)

func (f loginClaimFunc) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	return f(ctx, key, value, ttl)
}

func TestManagementHAJWTClaimDoesNotRetry(t *testing.T) {
	const tokenValue = "test-assertion"
	token := &jwt.Token{Claims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))}}
	verifications := 0
	authManager := &auth.MockManager{ValidateAndParseTokenFunc: func(_ context.Context, value string) (sharedauth.UserAuth, *jwt.Token, error) {
		require.Equal(t, tokenValue, value)
		verifications++
		if verifications == 1 {
			return sharedauth.UserAuth{}, nil, errors.New("provider keys refreshing")
		}
		return sharedauth.UserAuth{}, token, nil
	}}
	attempts := 0
	claims := loginClaimFunc(func(ctx context.Context, _, _ string, _ time.Duration) (bool, error) {
		attempts++
		deadline, bounded := ctx.Deadline()
		require.True(t, bounded)
		require.Positive(t, time.Until(deadline))
		require.LessOrEqual(t, time.Until(deadline), authCacheTimeout)
		return false, errors.New("claim reply unavailable")
	})
	s := Server{authManager: authManager, sessionStore: auth.NewSessionStore(claims)}
	_, err := s.validateToken(t.Context(), "peer", tokenValue)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Equal(t, 2, verifications)
	require.Equal(t, 1, attempts)
}

func sharedAuthStores(t *testing.T) (nbcache.Store, nbcache.Store) {
	t.Helper()
	opts, err := redis.ParseURL(testutil.RedisFixture(t))
	require.NoError(t, err)
	opts.MaxRetries = -1
	opts.ContextTimeoutEnabled = true
	first, second := redis.NewClient(opts), redis.NewClient(opts)
	t.Cleanup(func() {
		require.NoError(t, first.Close())
		require.NoError(t, second.Close())
	})
	prefix := "stage05-auth:" + uuid.NewString() + ":"
	return nbcache.NewRedisStore(first, prefix), nbcache.NewRedisStore(second, prefix)
}

func TestManagementHASharedSingleUseArtifacts(t *testing.T) {
	first, second := sharedAuthStores(t)
	ctx := t.Context()
	issue, consume := NewOneTimeTokenStore(ctx, first), NewOneTimeTokenStore(ctx, second)
	token, err := issue.GenerateToken("account", "service", time.Minute)
	require.NoError(t, err)
	require.ErrorContains(t, consume.ValidateAndConsumeContext(ctx, token, "other", "service"), "account ID mismatch")
	require.ErrorContains(t, consume.ValidateAndConsumeContext(ctx, token, "account", "other"), "service ID mismatch")

	const attempts = 16
	claim := make(chan error, attempts)
	start := make(chan struct{})
	for i := range attempts {
		store := consume
		if i%2 == 0 {
			store = issue
		}
		go func() {
			<-start
			claim <- store.ValidateAndConsumeContext(ctx, token, "account", "service")
		}()
	}
	close(start)

	successes := 0
	for range attempts {
		if err := <-claim; err == nil {
			successes++
		} else {
			require.NotErrorIs(t, err, ErrAuthStoreUnavailable)
			require.ErrorContains(t, err, "invalid token")
		}
	}
	require.Equal(t, 1, successes)

	a, b := NewSingleUseStore(ctx, first), NewSingleUseStore(ctx, second)
	const state = "test-state"
	require.NoError(t, a.Store(state, "test-verifier", time.Minute))
	type claimResult struct {
		value string
		found bool
		err   error
	}
	results := make(chan claimResult, attempts)
	start = make(chan struct{})
	for i := range attempts {
		store := a
		if i%2 == 0 {
			store = b
		}
		go func() {
			<-start
			value, found, err := store.Consume(ctx, state)
			results <- claimResult{value: value, found: found, err: err}
		}()
	}
	close(start)
	successes = 0
	for range attempts {
		result := <-results
		require.NoError(t, result.err)
		if result.found {
			require.Equal(t, "test-verifier", result.value)
			successes++
		}
	}
	require.Equal(t, 1, successes)
}

func TestManagementHASharedLoginAdmission(t *testing.T) {
	first, second := sharedAuthStores(t)
	ctx := t.Context()
	config := &lfConfig{
		reconnThreshold:   30 * time.Second,
		baseBlockDuration: time.Second,
		reconnLimitForBan: 3,
		metaChangeLimit:   2,
		maxBanLevel:       3,
	}
	a, b := newLoginFilterWithCfg(config), newLoginFilterWithCfg(config)
	a.shared, b.shared = first, second
	const peer = "fixture-peer"
	allowed, err := b.allowLoginContext(ctx, peer, 7)
	require.NoError(t, err, "a genuine cache miss must not fail admission")
	require.True(t, allowed)

	const attempts = 10
	start := make(chan struct{})
	results := make(chan error, attempts)
	for i := range attempts {
		filter := a
		if i%2 == 0 {
			filter = b
		}
		go func() {
			<-start
			allowed, err := filter.recordSharedSync(ctx, peer, 7)
			if err == nil && !allowed {
				err = errTestPeerBlocked
			}
			results <- err
		}()
	}
	close(start)
	successes := 0
	for range attempts {
		err := <-results
		if err == nil {
			successes++
		} else {
			require.ErrorIs(t, err, errTestPeerBlocked)
		}
	}
	require.Equal(t, config.reconnLimitForBan+1, successes, "the transition into a ban preserves the existing local decision")
	allowed, err = b.allowLoginContext(ctx, peer, 7)
	require.NoError(t, err)
	require.False(t, allowed, "a second replica observes the committed ban")

	broken := redis.NewClient(&redis.Options{Addr: "127.0.0.1:0", MaxRetries: -1})
	require.NoError(t, broken.Close())
	down := newLoginFilter()
	down.shared = nbcache.NewRedisStore(broken, "stage05-auth:closed:")
	allowed, err = down.allowLoginContext(ctx, peer, 7)
	require.False(t, allowed)
	require.ErrorIs(t, err, ErrAuthStoreUnavailable)
	artifacts := NewSingleUseStore(ctx, down.shared)
	_, _, err = artifacts.Consume(ctx, "state")
	require.ErrorIs(t, err, ErrAuthStoreUnavailable)
	require.ErrorIs(t, artifacts.StoreContext(ctx, "state", "fixture-verifier", time.Minute), ErrAuthStoreUnavailable)
	proxy := ProxyServiceServer{singleUseStore: artifacts}
	code, err := proxy.GenerateSessionCodeContext(ctx, "fixture-session-token")
	require.Empty(t, code)
	require.ErrorIs(t, err, ErrAuthStoreUnavailable)
}

var errTestPeerBlocked = errors.New("test peer is blocked")
