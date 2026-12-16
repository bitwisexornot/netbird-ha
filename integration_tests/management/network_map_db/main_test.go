//go:build integration

package networkmap_pgsql

import (
	"context"
	_ "embed"
	"os"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	networkmapdb "github.com/bitwisexornot/netbranch/management/internals/network_map_db"
	networkmap_pgsql "github.com/bitwisexornot/netbranch/management/internals/network_map_db/pgsql"
	networkmap_sqlite "github.com/bitwisexornot/netbranch/management/internals/network_map_db/sqlite"
	"github.com/bitwisexornot/netbranch/management/server/testutil"
	"github.com/bitwisexornot/netbranch/management/server/types"
)

//go:embed base_data.sql
var baseData string

var (
	pgstore     *networkmap_pgsql.PgStore
	sqlitestore *networkmap_sqlite.SqliteStore
	engine      string
)

func TestMain(m *testing.M) {
	var cleanup func() error
	fixtures, err := testutil.LoadFixtures()
	if err != nil {
		log.Fatal(err)
	}
	kind := os.Getenv("NETBRANCH_STORE_ENGINE")
	if kind == "" && fixtures.PostgresDSN != "" {
		kind = string(types.PostgresStoreEngine)
	}
	switch kind {
	case string(types.PostgresStoreEngine):
		if fixtures.PostgresDSN == "" {
			log.Fatal("PostgreSQL network map tests require the native PostgreSQL fixture URL")
		}
		engine = string(types.PostgresStoreEngine)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		pgstore, cleanup, err = createPGTestStore(ctx, baseData, fixtures.PostgresDSN)
		cancel()
		if err != nil {
			log.Fatal(err)
		}
		pgstore.UsingTimeZone(time.UTC)
	case "", string(types.SqliteStoreEngine):
		engine = string(types.SqliteStoreEngine)
		sqlitestore, cleanup = createSqliteTestStore(baseData)
	default:
		log.Fatalf("unsupported db '%s' in NETBRANCH_STORE_ENGINE env var", kind)
	}

	code := m.Run()

	if err := cleanup(); err != nil {
		log.Error(err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func conn(t *testing.T, ctx context.Context) networkmapdb.NetworkMapDBStoreConn {
	t.Helper()
	switch engine {
	case string(types.PostgresStoreEngine):
		c, err := pgstore.Pool.Acquire(ctx)
		require.NoError(t, err)
		t.Cleanup(c.Release)
		return pgstore.UsingConnection(c.Conn())
	case string(types.SqliteStoreEngine):
		return sqlitestore.UsingConn()
	}
	log.Fatalf("unknown db engine kind %s", engine)
	return nil
}

func store(t *testing.T) networkmapdb.NetworkMapDBStore {
	t.Helper()
	switch engine {
	case string(types.PostgresStoreEngine):
		return pgstore
	case string(types.SqliteStoreEngine):
		return sqlitestore
	}
	log.Fatalf("unknown db engine kind %s", engine)
	return nil
}

func execQuery(t *testing.T, ctx context.Context, q string) {
	t.Helper()
	switch engine {
	case string(types.PostgresStoreEngine):
		_, err := pgstore.Pool.Exec(ctx, q)
		assert.NoError(t, err)
	case string(types.SqliteStoreEngine):
		_, err := sqlitestore.Db.ExecContext(ctx, q)
		assert.NoError(t, err)
	}
}

// use to parse time in time.RFC3339Nano format
// returns the time in the UTC time zone
func mustParseTime(t string) *time.Time {
	tt, err := time.Parse(time.RFC3339Nano, t)
	if err != nil {
		panic(err)
	}

	utc := tt.UTC()
	return &utc
}
