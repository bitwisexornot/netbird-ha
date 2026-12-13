// sql_store_ephemeral_test.go|management/server/store/sql_store_ephemeral_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
)

func TestSqlStore_EphemeralCleanupDurableEligibility(t *testing.T) {
	runTestForAllEngines(t, "../testdata/extended-store.sql", func(t *testing.T, store Store) {
		ctx := t.Context()
		const idle = 10 * time.Minute
		addPeerConnectionTestPeers(t, store, "stage05-active", "stage05-idle", "stage05-recent")
		s := store.(*SqlStore)
		require.NoError(t, s.db.Model(&nbpeer.Peer{}).Where("id IN ?", []string{
			"stage05-active", "stage05-idle", "stage05-recent",
		}).Update("ephemeral", true).Error)

		require.NoError(t, store.RegisterInstance(ctx, "stage05-instance", "test"))
		applied, err := store.ConnectPeer(ctx, peerConnectionAccountID, "stage05-active", "stage05-instance", 100)
		require.NoError(t, err)
		require.True(t, applied)
		old := time.Now().UTC().Add(-2 * idle)
		setPeerLastSeen(t, store, "stage05-active", old)
		setPeerLastSeen(t, store, "stage05-idle", old)
		setPeerLastSeen(t, store, "stage05-recent", time.Now().UTC())

		found, err := store.ListEphemeralPeersDue(ctx, idle, "", 256)
		require.NoError(t, err)
		var selected []string
		for _, candidate := range found {
			selected = append(selected, candidate.ID)
		}
		require.Contains(t, selected, "stage05-idle")
		require.NotContains(t, selected, "stage05-active")
		require.NotContains(t, selected, "stage05-recent")
		_, err = store.LockEphemeralPeerCleanup(ctx, peerConnectionAccountID, "stage05-idle", idle)
		require.Error(t, err, "holding the guard without the transaction is unsafe")

		require.NoError(t, store.ExecuteInTransaction(ctx, func(tx Store) error {
			for id, want := range map[string]bool{"stage05-idle": true, "stage05-active": false, "stage05-recent": false} {
				eligible, err := tx.LockEphemeralPeerCleanup(ctx, peerConnectionAccountID, id, idle)
				require.NoError(t, err)
				require.Equal(t, want, eligible, id)
			}
			return nil
		}))
	})
}

func TestSqlStore_EphemeralCleanupSerializesReconnect(t *testing.T) {
	runTestForAllEngines(t, "../testdata/extended-store.sql", func(t *testing.T, store Store) {
		if store.(*SqlStore).GetStoreEngine() != types.PostgresStoreEngine {
			t.Skip("exercises PostgreSQL peer-row locks")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		const idle = 10 * time.Minute
		const id = "stage05-idle"
		addPeerConnectionTestPeers(t, store, id)
		require.NoError(t, store.(*SqlStore).db.Model(&nbpeer.Peer{}).Where("id = ?", id).Update("ephemeral", true).Error)
		setPeerLastSeen(t, store, id, time.Now().UTC().Add(-2*idle))
		require.NoError(t, store.RegisterInstance(ctx, "stage05-reconnect", "test"))

		type claimResult struct {
			applied bool
			err     error
		}
		result := make(chan claimResult, 1)
		require.NoError(t, store.ExecuteInTransaction(ctx, func(tx Store) error {
			eligible, err := tx.LockEphemeralPeerCleanup(ctx, peerConnectionAccountID, id, idle)
			require.NoError(t, err)
			require.True(t, eligible)
			started := make(chan struct{})
			go func() {
				close(started)
				applied, err := store.ConnectPeer(ctx, peerConnectionAccountID, id, "stage05-reconnect", 42)
				result <- claimResult{applied: applied, err: err}
			}()
			<-started
			select {
			case premature := <-result:
				t.Fatalf("reconnect escaped cleanup transaction: %+v", premature)
			case <-time.After(150 * time.Millisecond):
			}
			return tx.DeletePeer(ctx, peerConnectionAccountID, id)
		}))
		select {
		case claim := <-result:
			require.NoError(t, claim.err)
			require.False(t, claim.applied, "deletion won; reconnect must never leave an orphan session")
		case <-ctx.Done():
			t.Fatal("reconnect did not finish after cleanup committed")
		}
		require.Nil(t, getPeerConnection(t, store, id))
	})
}
