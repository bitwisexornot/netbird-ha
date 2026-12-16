//go:build integration

package networkmap_pgsql

import (
	"context"
	"errors"
	"fmt"
	"strings"

	networkmap_pgsql "github.com/bitwisexornot/netbranch/management/internals/network_map_db/pgsql"
	gormstore "github.com/bitwisexornot/netbranch/management/server/store"
	"github.com/bitwisexornot/netbranch/management/server/testutil"
)

func createPGTestStore(ctx context.Context, baseData, fixtureDSN string) (*networkmap_pgsql.PgStore, func() error, error) {
	dsn, cleanup, err := testutil.NewPostgresFixtureDatabase(ctx, fixtureDSN)
	if err != nil {
		return nil, nil, err
	}

	store, err := gormstore.NewPostgresqlStoreForTests(ctx, dsn, nil, false)
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("migrate PostgreSQL fixture: %w", err), cleanup())
	}
	if err := store.Close(ctx); err != nil {
		return nil, nil, errors.Join(fmt.Errorf("close PostgreSQL migration connection: %w", err), cleanup())
	}

	pgstore, err := networkmap_pgsql.NewPostgresqlStore(ctx, dsn)
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("open PostgreSQL network map fixture: %w", err), cleanup())
	}
	closeStore := func() error {
		return errors.Join(pgstore.Close(), cleanup())
	}

	for _, query := range strings.Split(baseData, ";") {
		if _, err := pgstore.Pool.Exec(ctx, query); err != nil {
			return nil, nil, errors.Join(fmt.Errorf("seed PostgreSQL network map fixture: %w", err), closeStore())
		}
	}

	return pgstore, closeStore, nil
}
