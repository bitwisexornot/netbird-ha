// grants_ha_test.go|management/internals/modules/mcpapi/grants_ha_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package mcpapi

import (
	"fmt"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/testutil"
)

func TestManagementHASharedMCPGrants(t *testing.T) {
	ctx := t.Context()
	opts, err := redis.ParseURL(testutil.RedisFixture(t))
	require.NoError(t, err)
	opts.MaxRetries = -1
	opts.ContextTimeoutEnabled = true
	first, second := redis.NewClient(opts), redis.NewClient(opts)
	t.Cleanup(func() {
		require.NoError(t, first.Close())
		require.NoError(t, second.Close())
	})

	prefix := "stage05-mcp:" + randomToken() + ":"
	a, b := NewRedisGrantStore(first, prefix), NewRedisGrantStore(second, prefix)
	isolated := NewRedisGrantStore(second, prefix+"isolated:")

	const code, grantA, grantB = "fixture-code", "grant-a", "grant-b"
	record := grantRecord{UserID: "fixture-user", AccountID: "fixture-account", ClientKey: "fixture-client", Current: "initial"}
	type startResult struct {
		id       string
		previous string
		reused   bool
		err      error
	}
	claims, start := make(chan startResult, 2), make(chan struct{})
	for _, request := range []struct {
		store GrantStore
		id    string
	}{{a, grantA}, {b, grantB}} {
		go func() {
			<-start
			previous, reused, err := request.store.start(ctx, code, time.Minute, request.id, record, time.Minute)
			claims <- startResult{request.id, previous, reused, err}
		}()
	}
	close(start)
	firstClaim, secondClaim := <-claims, <-claims
	require.NoError(t, firstClaim.err)
	require.NoError(t, secondClaim.err)
	require.NotEqual(t, firstClaim.reused, secondClaim.reused)
	if firstClaim.reused {
		firstClaim, secondClaim = secondClaim, firstClaim
	}
	id := firstClaim.id
	require.Equal(t, id, secondClaim.previous)
	_, found, err := isolated.load(ctx, id)
	require.NoError(t, err)
	require.False(t, found, "MCP grants remain scoped to their HA namespace")
	_, found, err = b.load(ctx, secondClaim.id)
	require.NoError(t, err)
	require.False(t, found, "a replay must not create a second grant")

	const rotations = 12
	type rotateResult struct {
		outcome rotationOutcome
		current string
		err     error
	}
	results, start := make(chan rotateResult, rotations), make(chan struct{})
	now := time.Now()
	for i := range rotations {
		store := a
		if i%2 == 0 {
			store = b
		}
		go func() {
			<-start
			outcome, current, err := store.rotate(ctx, id, record.Current, fmt.Sprintf("next-%d", i), now)
			results <- rotateResult{outcome, current, err}
		}()
	}
	close(start)
	rotated := 0
	current := ""
	for range rotations {
		result := <-results
		require.NoError(t, result.err)
		require.Contains(t, []rotationOutcome{grantRotated, grantServed}, result.outcome)
		if result.outcome == grantRotated {
			rotated++
		}
		if current == "" {
			current = result.current
		}
		require.Equal(t, current, result.current, "parallel refresh returns the same committed successor")
	}
	require.Equal(t, 1, rotated)
	deleted, err := b.revoke(ctx, id)
	require.NoError(t, err)
	require.True(t, deleted)
	_, found, err = a.load(ctx, id)
	require.NoError(t, err)
	require.False(t, found, "revocation is visible through the other connection")
}
