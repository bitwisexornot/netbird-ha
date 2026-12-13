// proxy_auth_test.go|management/internals/shared/grpc/proxy_auth_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package grpc

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gogrpc "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

func TestProxyTokenCompatibilityUsesExactStoredDigest(t *testing.T) {
	ctx := t.Context()
	directory := t.TempDir()
	writer, err := store.NewStore(ctx, types.SqliteStoreEngine, directory, nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, writer.Close(context.Background())) })

	account := "fixture-account"
	// Synthetic fixture issued by the legacy checksum algorithm. Only its
	// precomputed full-token digest exists in the durable store.
	const legacy = "nbx_StageFiveLegacyFormatVector1233MFzL7"
	const canonicalSpelling = "nbx_StageFiveLegacyFormatVector1230PCjjf"
	require.NoError(t, writer.SaveProxyAccessToken(ctx, &types.ProxyAccessToken{
		ID: "fixture-legacy", Name: "legacy", AccountID: &account,
		HashedToken: "8PCKgQ+jt1hoaMXxsewPxZ7ecdaKArvJCh47eWkLLdI=",
	}))
	canonical, err := types.CreateNewProxyAccessToken("fixture-new", time.Hour, &account, "fixture")
	require.NoError(t, err)
	require.NoError(t, writer.SaveProxyAccessToken(ctx, &canonical.ProxyAccessToken))
	expired, err := types.CreateNewProxyAccessToken("fixture-expired", 0, &account, "fixture")
	require.NoError(t, err)
	past := time.Now().Add(-time.Minute)
	expired.ExpiresAt = &past
	require.NoError(t, writer.SaveProxyAccessToken(ctx, &expired.ProxyAccessToken))

	reader, err := store.NewStore(ctx, types.SqliteStoreEngine, directory, nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, reader.Close(context.Background())) })
	unary, _, closeInterceptor := NewProxyAuthInterceptors(reader)
	t.Cleanup(closeInterceptor)
	call := func(account string, headers ...string) (any, error) {
		md := metadata.MD{"authorization": headers}
		return unary(metadata.NewIncomingContext(ctx, md), account,
			&gogrpc.UnaryServerInfo{FullMethod: "/management.ProxyService/ValidateSession"},
			func(ctx context.Context, request any) (any, error) {
				if err := enforceAccountScope(ctx, request.(string)); err != nil {
					return nil, err
				}
				return GetProxyTokenFromContext(ctx).ID, nil
			},
		)
	}

	got, err := call(account, "Bearer "+legacy)
	require.NoError(t, err)
	assert.Equal(t, "fixture-legacy", got)
	got, err = call(account, "Bearer "+string(canonical.PlainToken))
	require.NoError(t, err)
	assert.Equal(t, canonical.ID, got)

	_, err = call(account, "Bearer "+canonicalSpelling)
	assert.Equal(t, codes.Unauthenticated, status.Code(err), "format compatibility cannot alias another digest")
	_, err = call("different-fixture-account", "Bearer "+legacy)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = call(account, "Bearer "+string(expired.PlainToken))
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	_, err = call(account, "Bearer "+legacy, "Bearer "+string(canonical.PlainToken))
	assert.Equal(t, codes.Unauthenticated, status.Code(err))

	require.NoError(t, writer.RevokeProxyAccessToken(ctx, "fixture-legacy"))
	_, err = call(account, "Bearer "+legacy)
	assert.Equal(t, codes.Unauthenticated, status.Code(err), "revocation must be visible to the other store handle")
	valid, err := reader.IsProxyAccessTokenValid(ctx, "fixture-legacy")
	require.NoError(t, err)
	assert.False(t, valid)
}

type proxyAuthUnavailableStore struct{}

func (proxyAuthUnavailableStore) GetProxyAccessTokenByHashedToken(ctx context.Context, _ store.LockingStrength, _ types.HashedProxyToken) (*types.ProxyAccessToken, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (proxyAuthUnavailableStore) MarkProxyAccessTokenUsed(context.Context, string) error {
	return errors.New("unexpected last-used update")
}

func TestProxyTokenLookupDeadlineAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &proxyAuthInterceptor{store: proxyAuthUnavailableStore{}}
		validShape := metadata.Pairs("authorization", "Bearer nbx_StageFiveLegacyFormatVector1233MFzL7")
		ctx := metadata.NewIncomingContext(t.Context(), validShape)
		start := time.Now()
		_, err := i.doValidateProxyToken(ctx)
		assert.Equal(t, codes.Unavailable, status.Code(err))
		assert.Equal(t, proxyTokenStoreTimeout, time.Since(start))
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		_, err = i.doValidateProxyToken(canceled)
		assert.Equal(t, codes.Canceled, status.Code(err))
	})
}

type proxyTestTokenChecker func(context.Context, string) (bool, error)

func (f proxyTestTokenChecker) IsProxyAccessTokenValid(ctx context.Context, id string) (bool, error) {
	return f(ctx, id)
}

func TestProxyHeartbeatStopsWithoutValidToken(t *testing.T) {
	for name, check := range map[string]proxyTestTokenChecker{
		"revoked":        func(context.Context, string) (bool, error) { return false, nil },
		"storage outage": func(context.Context, string) (bool, error) { return false, errors.New("unavailable") },
		"storage timeout": func(ctx context.Context, _ string) (bool, error) {
			<-ctx.Done()
			return false, ctx.Err()
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &ProxyServiceServer{tokenChecker: check}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				conn := &proxyConnection{ctx: ctx, cancel: cancel, tokenID: "fixture-id"}
				done := make(chan struct{})
				go func() {
					defer close(done)
					// The proxy manager is nil. A liveness update must
					// never be attempted before this token passes revalidation.
					s.heartbeat(ctx, conn, nil)
				}()
				time.Sleep(time.Minute + proxyTokenStoreTimeout + time.Second)
				select {
				case <-done:
					assert.ErrorIs(t, ctx.Err(), context.Canceled)
				default:
					t.Fatal("proxy session survived failed token revalidation")
				}
			})
		})
	}
}

func TestProxySnapshotSendHonorsCredentialDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		streamClosed := make(chan struct{})
		defer close(streamClosed)
		start := time.Now()
		err := sendSnapshotFrame(ctx, func() error {
			<-streamClosed
			return nil
		})
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, time.Second, time.Since(start))
	})
}
