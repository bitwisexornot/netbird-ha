// map_views_test.go|management/internals/network_map_db/pgsql/map_views_test.go|rev 4.2.0
package networkmap_pgsql

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var mapDSNFile = flag.String("map-test-dsn-file", "", "protected runtime read DSN in disposable installed Debian QEMU guest")
var mapAccount = flag.String("map-test-account", "", "commissioned test account ID in the disposable guest")

// Run against a real commissioned writer/account, under its actual runtime
// role. Every statement is read-only; no fixture changes the signed state.
func TestCommissionedMapSnapshot(t *testing.T) {
	if *mapDSNFile == "" || *mapAccount == "" {
		t.Skip("requires installed QEMU writer and an explicit test account")
	}
	info, err := os.Stat(*mapDSNFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("provide a protected runtime DSN")
	}
	raw, err := os.ReadFile(*mapDSNFile)
	if err != nil {
		t.Fatal("cannot read runtime DSN")
	}
	defer clear(raw)
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal("invalid runtime DSN")
	}
	// One connection ensures the setting readback after commit tests exactly the
	// same backend, not another one which did not evaluate the map.
	cfg.MaxConns = 1
	cfg.MinConns = 0
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("cannot open runtime DB pool")
	}
	defer pool.Close()
	store := PgStore{Pool: pool}
	const settings = `SELECT pg_backend_pid(),current_setting('join_collapse_limit'),current_setting('from_collapse_limit')`
	var pid, pidAfter, pidIn int
	var join, from, joinAfter, fromAfter, joinDuringTx, fromDuringTx string
	if pool.QueryRow(ctx, settings).Scan(&pid, &join, &from) != nil {
		t.Fatal("cannot observe runtime planner defaults")
	}
	conn, err := store.BeginTx(ctx)
	if err != nil {
		t.Fatal("cannot begin bounded map read")
	}
	defer func() {
		if err := conn.RollbackTx(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			t.Errorf("roll back map snapshot: %v", err)
		}
	}()
	tx := conn.(*PgStoreConn).Conn.(pgx.Tx)
	if tx.QueryRow(ctx, settings).Scan(&pidIn, &joinDuringTx, &fromDuringTx) != nil || pidIn != pid || joinDuringTx != "1" || fromDuringTx != "1" {
		t.Fatal("map planner settings not local to snapshot")
	}
	var mode, iso string
	if tx.QueryRow(ctx, `SELECT current_setting('transaction_read_only'),current_setting('transaction_isolation')`).Scan(&mode, &iso) != nil || mode != "on" || iso != "repeatable read" {
		t.Fatal("map snapshot lost read-only repeatable isolation")
	}
	if _, err := conn.GetNetwork(ctx, *mapAccount); err != nil {
		t.Fatal("cannot read actual network serial")
	}
	groups, _, err := conn.GetGroups(ctx, *mapAccount)
	if err != nil {
		t.Fatal("actual map groups unavailable")
	}
	peers, _, err := conn.GetPeers(ctx, *mapAccount)
	if err != nil {
		t.Fatal("actual map peers unavailable")
	}
	if len(groups) == 0 {
		t.Fatal("installed test account has no groups")
	}
	rows, err := tx.Query(ctx, `SELECT g.id,m.peer_id FROM groups g LEFT JOIN authority_policy_members m
 ON m.group_id=g.id AND m.account_id=g.account_id WHERE g.account_id=$1`, *mapAccount)
	if err != nil {
		t.Fatal("canonical scoped membership unavailable")
	}
	expectedGroups := map[string][]string{}
	for rows.Next() {
		var id string
		var peer sql.NullString
		if rows.Scan(&id, &peer) != nil {
			rows.Close()
			t.Fatal("canonical membership decode")
		}
		if _, ok := expectedGroups[id]; !ok {
			expectedGroups[id] = nil
		}
		if peer.Valid {
			expectedGroups[id] = append(expectedGroups[id], peer.String)
		}
	}
	if rows.Err() != nil {
		rows.Close()
		t.Fatal("canonical membership incomplete")
	}
	rows.Close()
	actualGroups := map[string][]string{}
	for _, g := range groups {
		actualGroups[g.ID] = slices.Clone(g.Peers)
		slices.Sort(actualGroups[g.ID])
		if len(actualGroups[g.ID]) == 0 {
			actualGroups[g.ID] = nil
		}
	}
	for _, members := range expectedGroups {
		slices.Sort(members)
	}
	if !reflect.DeepEqual(actualGroups, expectedGroups) {
		t.Fatal("materialized membership diverged from scoped canonical policy")
	}
	rows, err = tx.Query(ctx, `SELECT p.id FROM peers p WHERE p.account_id=$1 AND
 ((p.proxy_meta_embedded AND p.user_id='' AND p.auth_pub_key<>'') OR EXISTS(
  SELECT FROM authority_live_peers l WHERE l.peer_id=p.id AND l.account_id=p.account_id
  AND l.peer_key=p.key))`, *mapAccount)
	if err != nil {
		t.Fatal("canonical live peers unavailable")
	}
	var expected []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil {
			rows.Close()
			t.Fatal("canonical peer decode")
		}
		expected = append(expected, id)
	}
	if rows.Err() != nil {
		rows.Close()
		t.Fatal("canonical peer observation incomplete")
	}
	rows.Close()
	actual := make([]string, 0, len(peers))
	for _, peer := range peers {
		actual = append(actual, peer.ID)
	}
	slices.Sort(expected)
	slices.Sort(actual)
	if !slices.Equal(expected, actual) {
		t.Fatal("materialized map diverged from current canonical peers")
	}
	if err := conn.CommitTx(ctx); err != nil {
		t.Fatal("bounded actual map transaction failed to commit")
	}
	if pool.QueryRow(ctx, settings).Scan(&pidAfter, &joinAfter, &fromAfter) != nil || pidAfter != pid || joinAfter != join || fromAfter != from {
		t.Fatal("map planner settings leaked to reused connection")
	}
	t.Logf("actual scoped map: %d groups and %d current peers; local planner restored, elapsed within 5-second map budget", len(groups), len(actual))
}
