package cmd

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbconfig "github.com/bitwisexornot/netbranch/management/internals/server/config"
)

func TestRequiresExternalProfile(t *testing.T) {
	for _, data := range []string{`{}`, `{"EmbeddedIdP":{"Enabled":false}}`, `{"HttpConfig":{"AuthAudience":"netbranch-cli"}}`, `{"DeviceAuthorizationFlow":{}}`} {
		path, err := createConfig(data)
		require.NoError(t, err)
		_, err = LoadMgmtConfig(t.Context(), path)
		require.Error(t, err)
		os.Remove(path)
	}
}

func TestApplyCommandLineOverridesWithoutHttpConfig(t *testing.T) {
	previousDomain, previousCertFile, previousCertKey := mgmtLetsencryptDomain, certFile, certKey
	t.Cleanup(func() {
		mgmtLetsencryptDomain, certFile, certKey = previousDomain, previousCertFile, previousCertKey
	})

	tests := []struct {
		name     string
		domain   string
		certFile string
		certKey  string
		want     nbconfig.HttpServerConfig
	}{
		{
			name:   "letsencrypt domain",
			domain: "mgmt.example.com",
			want:   nbconfig.HttpServerConfig{LetsEncryptDomain: "mgmt.example.com"},
		},
		{
			name:     "certificate files",
			certFile: "/etc/netbranch/tls/tls.crt",
			certKey:  "/etc/netbranch/tls/tls.key",
			want:     nbconfig.HttpServerConfig{CertFile: "/etc/netbranch/tls/tls.crt", CertKey: "/etc/netbranch/tls/tls.key"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgmtLetsencryptDomain, certFile, certKey = tt.domain, tt.certFile, tt.certKey
			cfg := &nbconfig.Config{}

			ApplyCommandLineOverrides(cfg)

			require.NotNil(t, cfg.HttpConfig, "HttpConfig should be created for the TLS flags")
			assert.Equal(t, tt.want, *cfg.HttpConfig, "HttpConfig should carry only the flag values")
		})
	}

	t.Run("no TLS flags", func(t *testing.T) {
		mgmtLetsencryptDomain, certFile, certKey = "", "", ""
		cfg := &nbconfig.Config{}

		ApplyCommandLineOverrides(cfg)

		assert.Nil(t, cfg.HttpConfig, "HttpConfig should stay unset so the embedded IdP does not warn about it")
	})
}

func createConfig(config string) (string, error) {
	tmpfile, err := os.CreateTemp("", "config.json")
	if err != nil {
		return "", err
	}
	_, err = tmpfile.Write([]byte(config))
	if err != nil {
		return "", err
	}

	if err := tmpfile.Close(); err != nil {
		return "", err
	}
	return tmpfile.Name(), nil
}
