package cmd

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	accesslogsmanager "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/accesslogs/manager"
)

func TestApplyAdminDefaultsCopiesServerStoreWithoutExposedAddress(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.ExposedAddress = ""
	cfg.Server.DataDir = "/srv/netbranch"
	cfg.Server.Store = StoreConfig{
		Engine: "postgres",
		DSN:    "postgres://user:pass@example.com/netbranch",
	}

	cfg.ApplyAdminDefaults()

	require.Equal(t, "/srv/netbranch", cfg.Management.DataDir)
	require.Equal(t, "postgres", cfg.Management.Store.Engine)
	require.Equal(t, cfg.Server.Store.DSN, cfg.Management.Store.DSN)
}

func TestCombinedAdminCommandsExcludeHumanCredentials(t *testing.T) {
	root := newAdminCommands()
	for _, name := range []string{"user", "mfa", "change-password", "reset-password"} {
		_, _, err := root.Find([]string{name})
		require.Error(t, err)
	}
}

func TestApplyServerStoreEnv(t *testing.T) {
	t.Setenv("NB_STORE_ENGINE_POSTGRES_DSN", "")
	t.Setenv("NB_STORE_ENGINE_SQLITE_FILE", "")

	applyServerStoreEnv(StoreConfig{Engine: "postgres", DSN: "postgres-dsn", File: "store.db"})
	require.Equal(t, "postgres-dsn", os.Getenv("NB_STORE_ENGINE_POSTGRES_DSN"))
	require.Equal(t, "store.db", os.Getenv("NB_STORE_ENGINE_SQLITE_FILE"))
}

func TestApplyAccessLogStoreEnv(t *testing.T) {
	keys := []string{accesslogsmanager.StoreEngineEnv, accesslogsmanager.PostgresDSNEnv, accesslogsmanager.SqliteFileEnv}
	for _, key := range keys {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}

	applyAccessLogStoreEnv(StoreConfig{})
	for _, key := range keys {
		_, ok := os.LookupEnv(key)
		require.False(t, ok, "%s should stay unset for an empty accessLogStore block", key)
	}

	applyAccessLogStoreEnv(StoreConfig{Engine: "Postgres", DSN: "postgres-dsn", File: "access_logs.db"})
	require.Equal(t, "postgres", os.Getenv(accesslogsmanager.StoreEngineEnv))
	require.Equal(t, "postgres-dsn", os.Getenv(accesslogsmanager.PostgresDSNEnv))
	require.Equal(t, "access_logs.db", os.Getenv(accesslogsmanager.SqliteFileEnv))
}
