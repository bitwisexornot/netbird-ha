// config_test.go|combined/cmd/config_test.go|rev 4.0.0

package cmd

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadConfigIgnoresEmptyNumericEnvironment(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	t.Setenv("NB_SERVER_METRICSPORT", "")

	cfg, err := LoadConfig("")
	require.NoError(t, err)
	assert.Equal(t, DefaultConfig().Server.MetricsPort, cfg.Server.MetricsPort,
		"An empty numeric environment variable should retain the previous default")
}

func TestSignalHAConfigFileIsFileOnly(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	t.Setenv("NB_SERVER_SIGNALHACONFIGFILE", "/unexpected/environment-override")
	withNoHA, err := LoadConfig(writeCombinedConfig(t, "without-ha.yaml", legacyCombinedServerFile))
	require.NoError(t, err)
	require.Empty(t, withNoHA.Server.SignalHAConfigFile)

	haPath := filepath.Join(t.TempDir(), "signal-ha.yaml")
	keyPath := filepath.Join(t.TempDir(), "issuer.pem")
	source, err := os.ReadFile(writeSecretEnvConfig(t, "", ""))
	require.NoError(t, err)
	yaml := string(source) + "  signalHAConfigFile: " + strconv.Quote(haPath) + "\n  peerAuth:\n    required: true\n    signingKeyFile: " + strconv.Quote(keyPath) + "\n"
	cfg, err := LoadConfig(writeCombinedConfig(t, "with-ha.yaml", yaml))
	require.NoError(t, err)
	require.Equal(t, haPath, cfg.Server.SignalHAConfigFile)
	require.NoError(t, cfg.Validate())

	cfg.Server.PeerAuth.Required = false
	require.ErrorContains(t, cfg.Validate(), "server.peerAuth.required")
	cfg.Server.PeerAuth.Required = true
	cfg.Server.PeerAuth.SigningKeyFile = "relative/issuer.pem"
	require.ErrorContains(t, cfg.Validate(), "absolute server.peerAuth.signingKeyFile")
	cfg.Server.PeerAuth.SigningKeyFile = keyPath
	cfg.Server.AuthSecret = "old-secret"
	require.ErrorContains(t, cfg.Validate(), "mutually exclusive")
	cfg.Server.AuthSecret = ""
	cfg.Server.SignalHAConfigFile = "relative/signal-ha.yaml"
	require.ErrorContains(t, cfg.Validate(), "absolute path")
	cfg.Server.SignalHAConfigFile = haPath
	cfg.Server.SignalURI = "https://external.example.com"
	require.ErrorContains(t, cfg.Validate(), "requires local Signal")
}

func TestLoadConfigTreatsEveryLegacyFileExtensionAsYAML(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	for _, name := range []string{"config.json", "config.toml"} {
		t.Run(name, func(t *testing.T) {
			configPath := writeCombinedConfig(t, name, `server:
  metricsPort: 9191
`)

			cfg, err := LoadConfig(configPath)
			if !assert.NoError(t, err, "Combined configuration files were historically decoded as YAML regardless of extension") {
				return
			}
			assert.Equal(t, 9191, cfg.Server.MetricsPort, "YAML content should load regardless of its file extension")
		})
	}
}

func TestLegacyCombinedConfigFlagRemainsRegistered(t *testing.T) {
	flag := rootCmd.PersistentFlags().Lookup("config")
	require.NotNil(t, flag, "Legacy config flag should remain registered")
	assert.Equal(t, "c", flag.Shorthand, "Legacy config shorthand should remain unchanged")
}

func TestLoadConfigSupportsYAMLWithoutKnownExtension(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	for _, name := range []string{"config", "config.conf"} {
		t.Run(name, func(t *testing.T) {
			configPath := writeCombinedConfig(t, name, `
server:
  exposedAddress: "https://netbranch.example.com"
  authSecret: "yaml-secret"
`)

			cfg, err := LoadConfig(configPath)
			require.NoError(t, err)
			assert.Equal(t, "yaml-secret", cfg.Server.AuthSecret, "Unknown extensions should remain YAML-compatible")
		})
	}
}

func TestLoadConfigSupportsLegacyYAMLBooleans(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	configPath := writeCombinedConfig(t, "config.yaml", `
server:
  exposedAddress: "https://netbranch.example.com"
  authSecret: "file-secret"
  disableAnonymousMetrics: yes
`)

	cfg, err := LoadConfig(configPath)
	require.NoError(t, err)
	assert.True(t, cfg.Server.DisableAnonymousMetrics, "Legacy YAML boolean values should remain supported")
}

func clearCombinedConfigEnvironment(t *testing.T) {
	t.Helper()
	clearCombinedEnvironmentType(t, reflect.TypeOf(CombinedConfig{}), "", make(map[reflect.Type]bool))
}

func clearCombinedEnvironmentType(t *testing.T, configType reflect.Type, prefix string, visiting map[reflect.Type]bool) {
	t.Helper()

	for configType.Kind() == reflect.Pointer {
		configType = configType.Elem()
	}
	if configType.Kind() != reflect.Struct || visiting[configType] {
		return
	}
	visiting[configType] = true
	defer delete(visiting, configType)

	for i := range configType.NumField() {
		field := configType.Field(i)
		if !field.IsExported() {
			continue
		}
		key := strings.Split(field.Tag.Get("yaml"), ",")[0]
		if key == "-" {
			continue
		}
		if key == "" {
			key = field.Name
		}
		if prefix != "" {
			key = prefix + "." + key
		}
		environmentName := "NB_" + strings.ToUpper(strings.NewReplacer(".", "_", "-", "_").Replace(key))
		t.Setenv(environmentName, "")
		require.NoError(t, os.Unsetenv(environmentName))
		clearCombinedEnvironmentType(t, field.Type, key, visiting)
	}
}

func writeCombinedConfig(t *testing.T, name, contents string) string {
	t.Helper()

	configPath := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(configPath, []byte(contents), 0o600))
	return configPath
}

const enrolledIdentity = `  identity:
    version: 1
    issuer: https://issuer.example
    jwksURL: https://console.example/.well-known/jwks.json
    caFile: /etc/netbranch/ca.pem
    tenant: site
    dashboardOrigin: https://console.example
    clientOrigin: https://login.example
    refreshSeconds: 240
    maxStaleSeconds: 300
    peerLeaseSeconds: 900
`

// Parser tests retain their file settings with the mandatory identity profile.
const legacyCombinedServerFile = `server:
  exposedAddress: "https://netbranch.example.com"
  authSecret: "file-secret"
` + enrolledIdentity

func TestLoadConfigPreservesLegacyEmptyStringEnvironmentIgnored(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	tests := []struct {
		name     string
		envName  string
		contents string
		validate func(*testing.T, *CombinedConfig)
	}{
		{
			name:     "empty NB_SERVER_LOGLEVEL keeps log level",
			envName:  "NB_SERVER_LOGLEVEL",
			contents: legacyCombinedServerFile,
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, "info", cfg.Server.LogLevel, "Legacy loader ignored the environment; an empty variable must not blank the log level")
				assert.Equal(t, "info", cfg.Relay.LogLevel, "Legacy relay log level inherited info")
				assert.Equal(t, "info", cfg.Management.LogLevel, "Legacy management log level inherited info")
			},
		},
		{
			name:     "empty NB_SERVER_EXPOSEDADDRESS keeps file value",
			envName:  "NB_SERVER_EXPOSEDADDRESS",
			contents: legacyCombinedServerFile,
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, "https://netbranch.example.com", cfg.Server.ExposedAddress, "Legacy loader ignored the environment; the file exposed address must be kept")
				assert.True(t, cfg.Management.Enabled, "Legacy ApplySimplifiedDefaults ran with the file exposed address")
				assert.NoError(t, cfg.Validate(), "Legacy config remained valid")
			},
		},
		{
			name:     "empty NB_SERVER_DATADIR keeps default",
			envName:  "NB_SERVER_DATADIR",
			contents: legacyCombinedServerFile,
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, "/var/lib/netbranch/", cfg.Server.DataDir, "Legacy loader ignored the environment; the default data dir must be kept")
				assert.Equal(t, "/var/lib/netbranch/", cfg.Management.DataDir, "Legacy management data dir came from the default")
				assert.NoError(t, cfg.Validate(), "Legacy config remained valid")
			},
		},
		{
			name:     "empty NB_SERVER_AUTHSECRET keeps file value",
			envName:  "NB_SERVER_AUTHSECRET",
			contents: legacyCombinedServerFile,
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, "file-secret", cfg.Server.AuthSecret, "Legacy loader ignored the environment; the file secret must be kept")
				assert.NoError(t, cfg.Validate(), "Legacy config remained valid")
			},
		},
		{
			name:     "empty NB_SERVER_LISTENADDRESS keeps default",
			envName:  "NB_SERVER_LISTENADDRESS",
			contents: legacyCombinedServerFile,
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, ":443", cfg.Server.ListenAddress, "Legacy loader ignored the environment; the default listen address must be kept")
			},
		},
		{
			name:     "empty NB_SERVER_HEALTHCHECKADDRESS keeps default",
			envName:  "NB_SERVER_HEALTHCHECKADDRESS",
			contents: legacyCombinedServerFile,
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, ":9000", cfg.Server.HealthcheckAddress, "Legacy loader ignored the environment; the default healthcheck address must be kept")
			},
		},
		{
			name:     "empty NB_SERVER_STORE_ENGINE keeps default",
			envName:  "NB_SERVER_STORE_ENGINE",
			contents: legacyCombinedServerFile,
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, "sqlite", cfg.Server.Store.Engine, "Legacy loader ignored the environment; the default store engine must be kept")
				assert.Equal(t, "sqlite", cfg.Management.Store.Engine, "Legacy management store engine came from the default")
			},
		},
		{
			name:     "empty NB_SERVER_LOGFILE keeps default",
			envName:  "NB_SERVER_LOGFILE",
			contents: legacyCombinedServerFile,
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, "console", cfg.Server.LogFile, "Legacy loader ignored the environment; the default console log target must be kept")
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.envName, "")
			configPath := writeCombinedConfig(t, "config.yaml", test.contents)
			cfg, err := LoadConfig(configPath)
			require.NoError(t, err)
			test.validate(t, cfg)
		})
	}
}

func TestLoadConfigPreservesLegacyUnparsableEnvironmentIgnored(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	tests := []struct {
		name     string
		envName  string
		envValue string
		validate func(*testing.T, *CombinedConfig)
	}{
		{name: "metrics port word", envName: "NB_SERVER_METRICSPORT", envValue: "abc", validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Equal(t, 9090, cfg.Server.MetricsPort, "Legacy loader ignored the environment; default metrics port must be kept")
		}},
		{name: "metrics port padded", envName: "NB_SERVER_METRICSPORT", envValue: " 9191 ", validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Equal(t, 9090, cfg.Server.MetricsPort, "Legacy loader ignored the environment; default metrics port must be kept")
		}},
		{name: "metrics port float", envName: "NB_SERVER_METRICSPORT", envValue: "9191.0", validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Equal(t, 9090, cfg.Server.MetricsPort, "Legacy loader ignored the environment; default metrics port must be kept")
		}},
		{name: "metrics port leading zero", envName: "NB_SERVER_METRICSPORT", envValue: "09090", validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Equal(t, 9090, cfg.Server.MetricsPort, "Legacy loader ignored the environment; default metrics port must be kept")
		}},
		{name: "metrics port hex", envName: "NB_SERVER_METRICSPORT", envValue: "0x10", validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Equal(t, 9090, cfg.Server.MetricsPort, "Legacy loader ignored the environment; default metrics port must be kept")
		}},
		{name: "negative uint", envName: "NB_SERVER_REVERSEPROXY_TRUSTEDHTTPPROXIESCOUNT", envValue: "-1", validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Equal(t, uint(0), cfg.Server.ReverseProxy.TrustedHTTPProxiesCount, "Legacy loader ignored the environment; default proxy count must be kept")
		}},
		{name: "sync version word", envName: "NB_SERVER_SUPPORTEDSYNCMESSAGEVERSIONS", envValue: "x", validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Nil(t, cfg.Server.SupportedSyncMessageVersions, "Legacy loader ignored the environment; sync version pointer must remain nil")
		}},
		{name: "boolean word", envName: "NB_SERVER_DISABLEANONYMOUSMETRICS", envValue: "maybe", validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.False(t, cfg.Server.DisableAnonymousMetrics, "Legacy loader ignored the environment; default boolean must be kept")
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.envName, test.envValue)
			configPath := writeCombinedConfig(t, "config.yaml", legacyCombinedServerFile)
			cfg, err := LoadConfig(configPath)
			if !assert.NoError(t, err, "Legacy loader never failed because of an environment variable") {
				return
			}
			test.validate(t, cfg)
			assert.NoError(t, cfg.Validate(), "Legacy config remained valid")
		})
	}
}

func TestLoadConfigPreservesLegacyBooleanEnvironmentSpellingsIgnored(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	for _, value := range []string{"1", "0", "t", "f", "T", "F", "TRUE", "true", "True", "FALSE", "yes", "no", "y", "n", "on", "off", "ON", "Y"} {
		t.Run("default_"+value, func(t *testing.T) {
			t.Setenv("NB_SERVER_DISABLEANONYMOUSMETRICS", value)
			configPath := writeCombinedConfig(t, "config.yaml", legacyCombinedServerFile)
			cfg, err := LoadConfig(configPath)
			require.NoError(t, err)
			assert.False(t, cfg.Server.DisableAnonymousMetrics,
				"Legacy booleans came only from YAML or the false default; environment spellings were not consulted")
		})
	}
	for _, value := range []string{"0", "f", "off", "no", "FALSE"} {
		t.Run("file_true_"+value, func(t *testing.T) {
			t.Setenv("NB_SERVER_DISABLEANONYMOUSMETRICS", value)
			configPath := writeCombinedConfig(t, "config.yaml", legacyCombinedServerFile+"  disableAnonymousMetrics: true\n")
			cfg, err := LoadConfig(configPath)
			require.NoError(t, err)
			assert.True(t, cfg.Server.DisableAnonymousMetrics,
				"Legacy booleans came only from YAML; an environment false spelling must not override the file")
		})
	}
}

func TestLoadConfigPreservesLegacyEmptyListEnvironmentIgnored(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	tests := []struct {
		name     string
		envName  string
		contents string
		validate func(*testing.T, *CombinedConfig)
	}{
		{name: "stun ports with exposed address", envName: "NB_SERVER_STUNPORTS", contents: legacyCombinedServerFile, validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Equal(t, []int{3478}, cfg.Server.StunPorts, "Legacy default STUN ports were kept")
		}},
		{name: "stun ports without exposed address", envName: "NB_SERVER_STUNPORTS", contents: "server: {}\n", validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Equal(t, []int{3478}, cfg.Server.StunPorts, "Legacy default STUN ports were kept even without exposedAddress")
		}},
		{name: "domains", envName: "NB_SERVER_TLS_LETSENCRYPT_DOMAINS", contents: legacyCombinedServerFile, validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Nil(t, cfg.Server.TLS.LetsEncrypt.Domains, "Legacy domains stayed nil when absent from the file")
		}},
		{name: "relay addresses", envName: "NB_SERVER_RELAYS_ADDRESSES", contents: legacyCombinedServerFile, validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Nil(t, cfg.Server.Relays.Addresses, "Legacy relay addresses stayed nil when absent from the file")
		}},
		{name: "stuns", envName: "NB_SERVER_STUNS", contents: legacyCombinedServerFile, validate: func(t *testing.T, cfg *CombinedConfig) {
			assert.Nil(t, cfg.Server.Stuns, "Legacy external STUN list stayed nil when absent from the file")
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.envName, "")
			configPath := writeCombinedConfig(t, "config.yaml", test.contents)
			cfg, err := LoadConfig(configPath)
			require.NoError(t, err)
			test.validate(t, cfg)
		})
	}
}

func TestLoadConfigPreservesLegacyMapEnvironmentIgnored(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	for _, value := range []string{"", "acc=1", `{"acc":1}`} {
		t.Run("value_"+value, func(t *testing.T) {
			t.Setenv("NB_SERVER_PERACCOUNTSUPPORTEDSYNCMESSAGEVERSIONS", value)
			configPath := writeCombinedConfig(t, "config.yaml", legacyCombinedServerFile)
			cfg, err := LoadConfig(configPath)
			if !assert.NoError(t, err, "Legacy loader never failed because of an environment variable") {
				return
			}
			assert.Nil(t, cfg.Server.PerAccountSupportedSyncMessageVersions, "Legacy map came only from YAML")
		})
	}
}

func TestLoadConfigPreservesLegacyStunsEnvironmentIgnored(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	tests := []struct {
		name    string
		envName string
	}{
		{name: "stuns list", envName: "NB_SERVER_STUNS"},
		{name: "stuns uri", envName: "NB_SERVER_STUNS_URI"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.envName, "stun:stun.example.com:3478")
			configPath := writeCombinedConfig(t, "config.yaml", legacyCombinedServerFile)
			cfg, err := LoadConfig(configPath)
			if !assert.NoError(t, err, "Legacy loader never failed because of an environment variable") {
				return
			}
			assert.Nil(t, cfg.Server.Stuns, "Legacy external STUN servers were only configurable via YAML")
			assert.True(t, cfg.Relay.Stun.Enabled, "Legacy local STUN stayed enabled")
			assert.Equal(t, []HostConfig{{URI: "stun:netbranch.example.com:3478"}}, cfg.Management.Stuns,
				"Legacy clients were pointed at the local STUN server")
		})
	}
}

func TestLoadConfigPreservesLegacyEmbeddedTopologyIgnoresEnvironment(t *testing.T) {
	clearCombinedConfigEnvironment(t)

	t.Run("relay addresses", func(t *testing.T) {
		t.Setenv("NB_SERVER_RELAYS_ADDRESSES", "rels://r1:443,rels://r2:443")
		configPath := writeCombinedConfig(t, "config.yaml", legacyCombinedServerFile)
		cfg, err := LoadConfig(configPath)
		require.NoError(t, err)
		assert.True(t, cfg.Relay.Enabled, "Legacy embedded relay stayed enabled because the environment was not consulted")
		assert.Equal(t, []string{"rels://netbranch.example.com"}, cfg.Management.Relays.Addresses,
			"Legacy clients were pointed at the embedded relay")
	})

	t.Run("signal uri", func(t *testing.T) {
		t.Setenv("NB_SERVER_SIGNALURI", "https://sig.example.com:443")
		configPath := writeCombinedConfig(t, "config.yaml", legacyCombinedServerFile)
		cfg, err := LoadConfig(configPath)
		require.NoError(t, err)
		assert.True(t, cfg.Signal.Enabled, "Legacy embedded signal stayed enabled because the environment was not consulted")
		assert.Equal(t, "https://netbranch.example.com", cfg.Management.SignalURI,
			"Legacy clients were pointed at the embedded signal")
	})
}

func TestLoadConfigPreservesLegacyAdminCommandsIgnoreEnvironment(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	for _, name := range []string{"NB_STORE_ENGINE_POSTGRES_DSN", "NB_STORE_ENGINE_SQLITE_FILE"} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}

	previousConfigPath := configPath
	previousLevel := log.GetLevel()
	t.Cleanup(func() {
		configPath = previousConfigPath
		log.SetLevel(previousLevel)
	})

	runAdmin := func(t *testing.T) (*CombinedConfig, error) {
		t.Helper()
		cmd := &cobra.Command{}
		cmd.SetContext(context.Background())
		var loaded *CombinedConfig
		err := withAdminConfig(cmd, func(_ context.Context, cfg *CombinedConfig) error {
			loaded = cfg
			return nil
		})
		return loaded, err
	}

	t.Run("store and data dir", func(t *testing.T) {
		t.Setenv("NB_SERVER_STORE_ENGINE", "postgres")
		t.Setenv("NB_SERVER_STORE_DSN", "host=x")
		t.Setenv("NB_SERVER_DATADIR", "/other")
		configPath = writeCombinedConfig(t, "config.yaml", legacyCombinedServerFile+"  dataDir: /srv/netbranch\n")

		cfg, err := runAdmin(t)
		require.NoError(t, err)
		assert.Equal(t, "/srv/netbranch", cfg.Management.DataDir, "Legacy admin commands operated on the data dir named in the file")
		assert.Equal(t, StoreConfig{Engine: "sqlite"}, cfg.Management.Store, "Legacy admin commands operated on the store named in the file")
		assert.Empty(t, os.Getenv("NB_STORE_ENGINE_POSTGRES_DSN"), "Legacy admin commands derived NB_STORE_ENGINE_POSTGRES_DSN from the file only")
	})

	t.Run("malformed numeric environment", func(t *testing.T) {
		t.Setenv("NB_SERVER_METRICSPORT", "abc")
		configPath = writeCombinedConfig(t, "config.yaml", legacyCombinedServerFile)

		_, err := runAdmin(t)
		assert.NoError(t, err, "Legacy admin commands never failed because of an environment variable")
	})
}

func TestLoadConfigTreatsAdditionalLegacyFileExtensionsAsYAML(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	for _, name := range []string{"config.env", "config.dotenv", "config.ini", "config.properties", "config.props", "config.prop", "config.hcl", "config.tfvars", "config.JSON"} {
		t.Run(name, func(t *testing.T) {
			configPath := writeCombinedConfig(t, name, `server:
  metricsPort: 9191
`)

			cfg, err := LoadConfig(configPath)
			if !assert.NoError(t, err, "Combined configuration files were historically decoded as YAML regardless of extension") {
				return
			}
			assert.Equal(t, 9191, cfg.Server.MetricsPort, "YAML content should load regardless of its file extension")
		})
	}
}

func TestLoadConfigPreservesLegacyStrictYAMLTyping(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	tests := []struct {
		name     string
		contents string
	}{
		{name: "quoted int", contents: "server:\n  metricsPort: \"9191\"\n"},
		{name: "str tagged int", contents: "server:\n  metricsPort: !!str 9191\n"},
		{name: "quoted uint", contents: "server:\n  reverseProxy:\n    trustedHTTPProxiesCount: \"3\"\n"},
		{name: "quoted int pointer", contents: "server:\n  supportedSyncMessageVersions: \"2\"\n"},
		{name: "quoted map value", contents: "server:\n  perAccountSupportedSyncMessageVersions: {abc: \"2\"}\n"},
		{name: "int as bool", contents: "server:\n  disableAnonymousMetrics: 1\n"},
		{name: "float as bool", contents: "server:\n  disableAnonymousMetrics: 1.0\n"},
		{name: "quoted true as bool", contents: "server:\n  disableAnonymousMetrics: \"true\"\n"},
		{name: "quoted zero as bool", contents: "server:\n  disableAnonymousMetrics: \"0\"\n"},
		{name: "t as bool", contents: "server:\n  disableAnonymousMetrics: t\n"},
		{name: "yEs as bool", contents: "server:\n  disableAnonymousMetrics: yEs\n"},
		{name: "scalar into int slice", contents: "server:\n  stunPorts: 3479\n"},
		{name: "csv into int slice", contents: "server:\n  stunPorts: \"3479,3480\"\n"},
		{name: "quoted element in int slice", contents: "server:\n  stunPorts: [3479, \"3480\"]\n"},
		{name: "csv into string slice", contents: "server:\n  tls:\n    letsencrypt:\n      domains: a.com,b.com\n"},
		{name: "empty string into int", contents: "server:\n  metricsPort: \"\"\n"},
		{name: "float overflow into int", contents: "server:\n  metricsPort: 99999999999999999999\n"},
		{name: "int overflow into int", contents: "server:\n  metricsPort: 9223372036854775808\n"},
		{name: "negative into uint", contents: "server:\n  reverseProxy:\n    trustedHTTPProxiesCount: -1\n"},
		{name: "map into struct slice", contents: "server:\n  stuns:\n    uri: stun:x:3478\n"},
		{name: "map into int slice", contents: "server:\n  stunPorts: {}\n"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configPath := writeCombinedConfig(t, "config.yaml", test.contents)
			_, err := LoadConfig(configPath)
			if !assert.Error(t, err, "Legacy yaml.v3 decoding rejected values whose YAML type did not match the Go field") {
				return
			}
			assert.ErrorContains(t, err, "invalid Combined YAML or field value", "Strict YAML typing reports a redacted startup diagnostic")
		})
	}
}

func TestLoadConfigPreservesLegacyUnquotedStringScalarText(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	for _, value := range []string{"0x10", "0755", "0123456789", "1234567890123456789012345", "1.50", "1e3", ".inf", "true", "2001-12-14"} {
		t.Run(value, func(t *testing.T) {
			configPath := writeCombinedConfig(t, "config.yaml", "server:\n  authSecret: "+value+"\n")
			cfg, err := LoadConfig(configPath)
			if !assert.NoError(t, err, "Legacy yaml.v3 decoded any unquoted scalar into a string field") {
				return
			}
			assert.Equal(t, value, cfg.Server.AuthSecret, "Legacy yaml.v3 kept the original scalar text for string fields")
		})
	}
}

func TestLoadConfigPreservesLegacyEmptyIntegerEnvironmentKeepsFileValue(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	const contents = legacyCombinedServerFile + `  reverseProxy:
    trustedPeers: ["192.0.2.7/32"]
    trustedHTTPProxiesCount: 3
    accessLogRetentionDays: 30
    accessLogCleanupIntervalHours: 12
`
	tests := []struct {
		name     string
		envName  string
		validate func(*testing.T, *CombinedConfig)
	}{
		{
			name:    "empty NB_SERVER_REVERSEPROXY_TRUSTEDHTTPPROXIESCOUNT keeps uint from file",
			envName: "NB_SERVER_REVERSEPROXY_TRUSTEDHTTPPROXIESCOUNT",
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, uint(3), cfg.Server.ReverseProxy.TrustedHTTPProxiesCount,
					"Legacy loader ignored the environment; an empty variable must not blank the uint proxy count set in the file")
				assert.Equal(t, uint(3), cfg.Management.ReverseProxy.TrustedHTTPProxiesCount,
					"Legacy management reverse proxy was copied from the file because the proxy count was non-zero")
			},
		},
		{
			name:    "empty NB_SERVER_REVERSEPROXY_ACCESSLOGRETENTIONDAYS keeps int from file",
			envName: "NB_SERVER_REVERSEPROXY_ACCESSLOGRETENTIONDAYS",
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, 30, cfg.Server.ReverseProxy.AccessLogRetentionDays,
					"Legacy loader ignored the environment; an empty variable must not blank the retention days set in the file")
				assert.Equal(t, 30, cfg.Management.ReverseProxy.AccessLogRetentionDays,
					"Legacy management reverse proxy carried the 30 day retention from the file")
			},
		},
		{
			name:    "empty NB_SERVER_REVERSEPROXY_ACCESSLOGCLEANUPINTERVALHOURS keeps int from file",
			envName: "NB_SERVER_REVERSEPROXY_ACCESSLOGCLEANUPINTERVALHOURS",
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, 12, cfg.Server.ReverseProxy.AccessLogCleanupIntervalHours,
					"Legacy loader ignored the environment; an empty variable must not blank the cleanup interval set in the file")
				assert.Equal(t, 12, cfg.Management.ReverseProxy.AccessLogCleanupIntervalHours,
					"Legacy management reverse proxy carried the 12 hour cleanup interval from the file")
			},
		},
		{
			name:    "empty NB_SERVER_METRICSPORT keeps int from file",
			envName: "NB_SERVER_METRICSPORT",
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, 9191, cfg.Server.MetricsPort,
					"Legacy loader ignored the environment; an empty variable must not blank the metrics port set in the file")
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.envName, "")
			configPath := writeCombinedConfig(t, "config.yaml", contents+"  metricsPort: 9191\n")
			cfg, err := LoadConfig(configPath)
			require.NoError(t, err)
			test.validate(t, cfg)
			assert.NoError(t, cfg.Validate(), "Legacy config remained valid")
		})
	}
}

func TestLoadConfigPreservesLegacyNullSequenceItemsAreDropped(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	tests := []struct {
		name     string
		contents string
		validate func(*testing.T, *CombinedConfig)
	}{
		{
			name:     "null stuns item",
			contents: legacyCombinedServerFile + "  stuns:\n    - null\n",
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Empty(t, cfg.Server.Stuns, "Legacy yaml.v3 dropped null sequence items, leaving no external STUN servers")
				assert.True(t, cfg.Relay.Stun.Enabled, "Legacy local STUN stayed enabled because no external STUN server survived decoding")
				assert.Equal(t, []HostConfig{{URI: "stun:netbranch.example.com:3478"}}, cfg.Management.Stuns,
					"Legacy clients were pointed at the local STUN server")
			},
		},
		{
			name:     "null relay address item",
			contents: legacyCombinedServerFile + "  relays:\n    addresses:\n      - null\n",
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Empty(t, cfg.Server.Relays.Addresses, "Legacy yaml.v3 dropped null sequence items, leaving no external relay addresses")
				assert.True(t, cfg.Relay.Enabled, "Legacy embedded relay stayed enabled because no external relay address survived decoding")
				assert.Equal(t, []string{"rels://netbranch.example.com"}, cfg.Management.Relays.Addresses,
					"Legacy clients were pointed at the embedded relay")
			},
		},
		{
			name:     "null letsencrypt domain item",
			contents: legacyCombinedServerFile + "  tls:\n    letsencrypt:\n      enabled: true\n      dataDir: /le\n      domains:\n        - null\n",
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Empty(t, cfg.Server.TLS.LetsEncrypt.Domains, "Legacy yaml.v3 dropped null sequence items, leaving no Let's Encrypt domains")
				assert.False(t, cfg.HasLetsEncrypt(), "Legacy Let's Encrypt was not considered configured without a surviving domain")
			},
		},
		{
			name:     "null stun port item after a valid port",
			contents: legacyCombinedServerFile + "  stunPorts:\n    - 3478\n    - null\n",
			validate: func(t *testing.T, cfg *CombinedConfig) {
				assert.Equal(t, []int{3478}, cfg.Server.StunPorts, "Legacy yaml.v3 dropped the null port item and kept only 3478")
				assert.NoError(t, cfg.Validate(), "Legacy config validated because no zero port was retained")
				assert.Equal(t, []int{3478}, cfg.Relay.Stun.Ports, "Legacy local STUN listened only on 3478")
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configPath := writeCombinedConfig(t, "config.yaml", test.contents)
			cfg, err := LoadConfig(configPath)
			require.NoError(t, err)
			test.validate(t, cfg)
		})
	}
}

func TestLoadConfigPreservesLegacyRejectionOfRealTOMLContent(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	configPath := writeCombinedConfig(t, "config.toml", `[server]
exposedAddress = "https://netbranch.example.com"
authSecret = "s"
metricsPort = 9191
`)

	_, err := LoadConfig(configPath)
	if !assert.Error(t, err, "Legacy loader always decoded the file as YAML regardless of the .toml extension; a TOML table header parsed as a YAML sequence and was rejected, so the server did not start") {
		return
	}
	assert.ErrorContains(t, err, "failed to parse config file:", "Legacy parse errors were prefixed with 'failed to parse config file:'")
	assert.ErrorContains(t, err, "invalid Combined YAML or field value",
		"Startup diagnostics omit input content from the YAML decoder error")
}

func TestCombinedIdentity(t *testing.T) {
	const data = `server:
  exposedAddress: https://netbranch.example
  authSecret: safe-fixture
` + enrolledIdentity
	cfg, err := LoadConfig(writeCombinedConfig(t, "server.yaml", data))
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
	mgmt, err := cfg.ToManagementConfig()
	require.NoError(t, err)
	require.Equal(t, cfg.Server.Identity, mgmt.Identity)
	for _, bad := range []string{"  auth: {}", "  authStore: {}", "  unexpected: true", "    version: 1", "---\nserver: {}"} {
		_, err := LoadConfig(writeCombinedConfig(t, "bad.yaml", data+bad))
		require.Error(t, err)
	}
}
