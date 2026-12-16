// sql_store_idp_migration_test.go|management/server/activity/store/sql_store_idp_migration_test.go|rev 2.1.0
package store

import (
	"reflect"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/activity"
	"github.com/bitwisexornot/netbranch/util/crypt"
	"github.com/stretchr/testify/require"
)

// The offline conversion preserves historical account-local identities. A
// replacement actor may create new events but cannot relabel the event ledger.
func TestPrincipalHistorySurvivesMigration(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	open := func() *Store {
		db, err := NewSqlStore(ctx, dir, key)
		require.NoError(t, err)
		return db
	}
	db := open()
	_, exists := reflect.TypeOf(db).MethodByName("UpdateUserID")
	require.False(t, exists, "an in-place rewrite would change audit history")
	save := func(account, actor, target string) {
		_, err := db.Save(ctx, &activity.Event{Timestamp: time.Now().UTC(), Activity: activity.PeerAddedByUser,
			InitiatorID: actor, TargetID: target, AccountID: account})
		require.NoError(t, err)
	}
	save("alpha", "old-user", "peer")
	save("alpha", "another", "old-user")
	save("beta", "old-user", "other-peer")
	require.NoError(t, db.Close(ctx))
	db = open()
	t.Cleanup(func() { require.NoError(t, db.Close(ctx)) })
	save("alpha", "successor", "peer")
	for account, want := range map[string][]string{"alpha": {"old-user/peer", "another/old-user", "successor/peer"}, "beta": {"old-user/other-peer"}, "unassigned": {}} {
		events, err := db.Get(ctx, account, 0, 10, false)
		require.NoError(t, err)
		got := make([]string, 0, len(events))
		for _, e := range events {
			require.Equal(t, account, e.AccountID)
			got = append(got, e.InitiatorID+"/"+e.TargetID)
		}
		require.ElementsMatch(t, want, got)
	}
}
