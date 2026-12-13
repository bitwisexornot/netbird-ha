// lease_test.go|tests/integration/guest/ha_lease/lease_test.go|rev 0.1.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build stage04_ha

package halease

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/netbirdio/netbird/shared/distributed"
)

type durableStore struct{ db *sql.DB }

func newDurableStore(t *testing.T) durableStore {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "authority.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE authority (
		namespace TEXT NOT NULL, resource TEXT NOT NULL, generation INTEGER NOT NULL,
		owner TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(namespace, resource)
	)`); err != nil {
		t.Fatal(err)
	}
	return durableStore{db: db}
}

func (s durableStore) WithFence(ctx context.Context, f distributed.Fence, change func(context.Context, *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `
	INSERT INTO authority(namespace, resource, generation, owner, value) VALUES (?, ?, ?, ?, '')
	ON CONFLICT(namespace, resource) DO UPDATE SET generation=excluded.generation, owner=excluded.owner
	WHERE authority.generation < excluded.generation
	   OR (authority.generation = excluded.generation AND authority.owner = excluded.owner)
	`, f.Namespace, f.Resource, f.Generation, f.Owner)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return distributed.ErrFenceRejected
	}
	if err := change(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func writeValue(f distributed.Fence, value string) func(context.Context, *sql.Tx) error {
	return func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE authority SET value=? WHERE namespace=? AND resource=?",
			value, f.Namespace, f.Resource)
		return err
	}
}

func assertDurableValue(t *testing.T, ctx context.Context, store durableStore, f distributed.Fence, expected string) {
	t.Helper()
	var value, owner string
	var generation int64
	err := store.db.QueryRowContext(ctx, "SELECT value, generation, owner FROM authority WHERE namespace=? AND resource=?",
		f.Namespace, f.Resource).Scan(&value, &generation, &owner)
	if err != nil || value != expected || generation != f.Generation || owner != f.Owner {
		t.Fatalf("durable store did not retain the expected writer and value: %v", err)
	}
}

func assertExclusive(t *testing.T, ctx context.Context, lock *distributed.RedisLock, key string) {
	t.Helper()
	contender, err := lock.Acquire(ctx, key, 3*time.Second)
	if contender != nil {
		_ = contender.Release(ctx)
	}
	if !errors.Is(err, distributed.ErrLeaseHeld) {
		t.Fatalf("held lock was not exclusive: %v", err)
	}
}

func acquire(t *testing.T, ctx context.Context, lock *distributed.RedisLock, key string) *distributed.Lease {
	t.Helper()
	lease, err := lock.Acquire(ctx, key, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = lease.Release(cleanup)
	})
	return lease
}

func TestReacquisitionAndDurableFence(t *testing.T) {
	server := newNativeRedis(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	manager := distributed.NewRedisLock(server.clientFor(t, ctx, "stage04-lock", "same-instance"))
	store := newDurableStore(t)
	const resource = "service-one"
	first := acquire(t, ctx, manager, resource)
	assertExclusive(t, ctx, manager, resource)
	if err := distributed.Mutate(ctx, first, store, writeValue(first.Fence(), "initial")); err != nil {
		t.Fatal(err)
	}
	if err := first.Release(ctx); err != nil {
		t.Fatal(err)
	}
	second := acquire(t, ctx, manager, resource)
	old, current := first.Fence(), second.Fence()
	if current.Generation <= old.Generation || current.Owner == old.Owner {
		t.Fatal("reacquiring in the same instance did not generate a new fence and owner")
	}
	if err := first.Release(ctx); err != nil {
		t.Fatalf("stale release was not idempotent: %v", err)
	}
	if err := first.Renew(ctx); !errors.Is(err, distributed.ErrLeaseLost) {
		t.Fatalf("released owner renewed: %v", err)
	}
	assertExclusive(t, ctx, manager, resource)
	if err := second.Renew(ctx); err != nil {
		t.Fatalf("the new owner could not renew after the previous owner's late operations: %v", err)
	}
	if err := distributed.Mutate(ctx, second, store, writeValue(current, "current")); err != nil {
		t.Fatal(err)
	}
	if err := store.WithFence(ctx, old, writeValue(old, "stale")); !errors.Is(err, distributed.ErrFenceRejected) {
		t.Fatalf("durable SQLite write admitted an earlier fence: %v", err)
	}
	if err := distributed.Mutate(ctx, first, store, writeValue(old, "stale")); !errors.Is(err, distributed.ErrLeaseLost) {
		t.Fatalf("lease mutation did not reject release: %v", err)
	}
	assertDurableValue(t, ctx, store, current, "current")
	t.Log("contention, same-instance new fence, stale cleanup, and transactional SQLite fencing")
}

func TestExpiryAndRedisReconnect(t *testing.T) {
	server := newNativeRedis(t)
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	client := server.clientFor(t, ctx, "stage04-lock", "same-instance")
	manager := distributed.NewRedisLock(client)
	store := newDurableStore(t)
	const resource = "outage-resource"
	previous := acquire(t, ctx, manager, resource)
	lastFence := previous.Fence()
	if err := distributed.Mutate(ctx, previous, store, writeValue(lastFence, "pre-outage")); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	inFlight := make(chan error, 1)
	go func() {
		inFlight <- distributed.Mutate(ctx, previous, store, func(txCtx context.Context, tx *sql.Tx) error {
			if err := writeValue(lastFence, "uncommitted")(txCtx, tx); err != nil {
				return err
			}
			close(started)
			<-txCtx.Done()
			return context.Cause(txCtx)
		})
	}()
	select {
	case <-started:
	case err := <-inFlight:
		t.Fatalf("could not establish the in-flight SQLite write: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight SQLite write did not start")
	}
	server.stop(t)
	select {
	case <-previous.Context().Done():
	case <-time.After(8 * time.Second):
		t.Fatal("lease context did not cancel after Redis went offline")
	}
	select {
	case err := <-inFlight:
		if !errors.Is(err, distributed.ErrLeaseLost) {
			t.Fatalf("lease loss did not cancel the in-flight mutation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight SQLite mutation did not roll back")
	}
	assertDurableValue(t, ctx, store, lastFence, "pre-outage")
	if err := previous.Check(); !errors.Is(err, distributed.ErrLeaseLost) {
		t.Fatalf("old lease remained usable during outage: %v", err)
	}
	if err := distributed.Mutate(ctx, previous, store, writeValue(lastFence, "offline write")); !errors.Is(err, distributed.ErrLeaseLost) {
		t.Fatalf("the lost lease allowed a mutation during outage: %v", err)
	}
	// The live TTL and persisted absolute expiration gate reacquisition.
	server.start(t)
	pingCtx, stopPing := context.WithTimeout(ctx, 3*time.Second)
	defer stopPing()
	for client.Ping(pingCtx).Err() != nil {
		if pingCtx.Err() != nil {
			t.Fatal("the original Redis client could not reconnect")
		}
		time.Sleep(100 * time.Millisecond)
	}
	var fresh *distributed.Lease
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		var err error
		fresh, err = manager.Acquire(ctx, resource, 3*time.Second)
		if err == nil {
			break
		}
		if !errors.Is(err, distributed.ErrLeaseHeld) {
			t.Fatalf("live Redis did not recover for the original client: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if fresh == nil {
		t.Fatal("the abandoned lease did not expire in Redis")
	}
	defer fresh.Release(ctx)
	current := fresh.Fence()
	if current.Generation <= lastFence.Generation || current.Owner == lastFence.Owner {
		t.Fatal("Redis restart did not retain the fencing counter")
	}
	if err := previous.Release(ctx); err != nil {
		t.Fatal(err)
	}
	assertExclusive(t, ctx, manager, resource)
	if err := distributed.Mutate(ctx, fresh, store, writeValue(current, "post-outage")); err != nil {
		t.Fatal(err)
	}
	if err := store.WithFence(ctx, lastFence, writeValue(lastFence, "stale after reconnect")); !errors.Is(err, distributed.ErrFenceRejected) {
		t.Fatalf("earlier fence admitted after reconnect: %v", err)
	}
	assertDurableValue(t, ctx, store, current, "post-outage")
	t.Log("lease cancellation, real TTL expiry, same-client Redis reconnect, and persistent fences")
}

func TestLateRenewAndReleaseAfterExpiry(t *testing.T) {
	server := newNativeRedis(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	const namespace, key = "stage04-lock", "expire-live-lease"
	manager := distributed.NewRedisLock(server.clientFor(t, ctx, namespace, "same-instance"))
	old, err := manager.Acquire(ctx, key, 12*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Release(ctx)
	// Advance expiry of an actual acquired key so Redis sees the replacement
	// while the old owner's local deadline still permits an attempted renew.
	expired, err := server.admin.PExpireAt(ctx, distributed.NamespaceKey(namespace, "lock", key, "lease"),
		time.Now().Add(-time.Second)).Result()
	if err != nil || !expired {
		t.Fatalf("could not advance the live lease expiry: %v", err)
	}
	replacement := acquire(t, ctx, manager, key)
	if err := old.Check(); err != nil {
		t.Fatalf("old owner reached its local deadline before the atomic comparison: %v", err)
	}
	if err := old.Renew(ctx); !errors.Is(err, distributed.ErrLeaseLost) {
		t.Fatalf("Redis did not reject the stale owner's renewal: %v", err)
	}
	if err := old.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := replacement.Renew(ctx); err != nil {
		t.Fatalf("stale operations disturbed the replacement: %v", err)
	}
	assertExclusive(t, ctx, manager, key)
}

func TestAuthenticatedOwnerSurvivesLegacyClaim(t *testing.T) {
	server := newNativeRedis(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	first := server.clientFor(t, ctx, "stage04-peers", "first-node")
	second := server.clientFor(t, ctx, "stage04-peers", "second-node")
	initial := distributed.NewRegistry(first)
	claimant := distributed.NewRegistry(second)
	newOwner := func(node string, authenticated bool) distributed.Owner {
		token, err := distributed.NewToken()
		if err != nil {
			t.Fatal(err)
		}
		return distributed.Owner{Node: node, Token: token, Authenticated: authenticated}
	}
	original := newOwner(first.InstanceID(), true)
	legacy := newOwner(second.InstanceID(), false)
	replacement := newOwner(second.InstanceID(), true)
	const key = "fixture-peer"
	if claimed, err := initial.Claim(ctx, key, original); err != nil || !claimed {
		t.Fatalf("initial authenticated claim failed: %v", err)
	}
	if claimed, err := claimant.Claim(ctx, key, legacy); err != nil || claimed {
		t.Fatalf("legacy claim replaced the authenticated owner: %v", err)
	}
	if claimed, err := claimant.Claim(ctx, key, replacement); err != nil || !claimed {
		t.Fatalf("authenticated takeover failed: %v", err)
	}
	if renewed, err := initial.Renew(ctx, key, original); err != nil || renewed {
		t.Fatalf("old owner renewed after takeover: %v", err)
	}
	if released, err := initial.Release(ctx, key, original); err != nil || released {
		t.Fatalf("old owner released its replacement: %v", err)
	}
	if owner, found, err := initial.Lookup(ctx, key); err != nil || !found || owner != replacement {
		t.Fatalf("Redis did not retain the authenticated replacement: %v", err)
	}
}
