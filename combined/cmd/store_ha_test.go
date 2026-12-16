// store_ha_test.go|combined/cmd/store_ha_test.go|rev 4.0.0

package cmd

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestHARejectsIgnoredEndpoints(t *testing.T) {
	cfg, err := LoadConfig(writeSecretEnvConfig(t, "secret", "encrypted"))
	require.NoError(t, err)
	cfg.Server.ManagementHAConfigFile = "/protected/ha.yaml"
	cfg.Server.Store.Engine = "postgres"
	require.NoError(t, cfg.Validate())
	for _, change := range []func(*ServerConfig){
		func(s *ServerConfig) { s.Store.Engine = "sqlite" },
		func(s *ServerConfig) { s.Store.DSN = "private-connection" },
		func(s *ServerConfig) { s.Store.File = "/elsewhere" },
		func(s *ServerConfig) { s.AccessLogStore.Engine = "postgres" },
		func(s *ServerConfig) { s.AccessLogStore.DSN = "private-connection" },
		func(s *ServerConfig) { s.ActivityStore.Engine = "postgres" },
		func(s *ServerConfig) { s.ActivityStore.DSN = "private-connection" },
		func(s *ServerConfig) { s.CacheRedisURLFile = "/elsewhere" },
	} {
		altered := *cfg
		change(&altered.Server)
		err = altered.Validate()
		require.Error(t, err)
		require.NotContains(t, err.Error(), "private-connection")
	}
}
