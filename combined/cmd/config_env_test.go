package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbconfig "github.com/bitwisexornot/netbranch/management/internals/server/config"
	"github.com/bitwisexornot/netbranch/shared/peerauth"
)

const envRelayAuthSecret = "NB_AUTH_SECRET"
const envStoreEncryptionKey = "NB_STORE_ENCRYPTION_KEY"

func unsetSecretEnvs(t *testing.T) {
	t.Helper()
	t.Setenv(envRelayAuthSecret, "")
	t.Setenv(envStoreEncryptionKey, "")
	require.NoError(t, os.Unsetenv(envRelayAuthSecret))
	require.NoError(t, os.Unsetenv(envStoreEncryptionKey))
}

func writeSecretEnvConfig(t *testing.T, authSecret, encryptionKey string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := fmt.Sprintf(`
server:
  exposedAddress: "https://example.com:443"
  identity:
    version: 1
    issuer: https://auth.example
    jwksURL: https://console.example/.well-known/jwks.json
    caFile: /etc/netbranch/trust/ca.pem
    dashboardOrigin: https://console.example
    clientOrigin: https://login.example
    tenant: test
    refreshSeconds: 240
    maxStaleSeconds: 300
    peerLeaseSeconds: 900
  dataDir: %q
  authSecret: %q
  store:
    encryptionKey: %q
`, dir, authSecret, encryptionKey)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestCombinedFileSecrets(t *testing.T) {
	t.Setenv(envRelayAuthSecret, "external")
	t.Setenv(envStoreEncryptionKey, "external")
	cfg, err := LoadConfig(writeSecretEnvConfig(t, "relay", "store"))
	require.NoError(t, err)
	require.Equal(t, "relay", cfg.Server.AuthSecret)
	require.Equal(t, "store", cfg.Server.Store.EncryptionKey)
	require.NoError(t, cfg.Validate())
}
func TestToManagementConfigPeerAuth(t *testing.T) {
	unsetSecretEnvs(t)
	mgmtPub, mgmtPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(mgmtPriv)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "peer_auth.pem")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))

	path := writeSecretEnvConfig(t, "relay-secret", "")
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	content = append(content, []byte("  peerAuth:\n    signingKeyFile: "+keyFile+"\n")...)
	require.NoError(t, os.WriteFile(path, content, 0o600))

	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
	mgmt, err := cfg.ToManagementConfig()
	require.NoError(t, err)

	assert.Equal(t, nbconfig.PeerAuth{SigningKeyFile: keyFile}, mgmt.PeerAuth, "server.peerAuth must reach the Management config")

	keys, err := localPeerAuthKeys(cfg)
	require.NoError(t, err)
	assert.Equal(t, map[peerauth.KeyID]ed25519.PublicKey{peerauth.Ed25519KeyID(mgmtPub): mgmtPub}, keys.Ed25519,
		"the local Relay and Signal must verify with the public key of the key Management signs with")
}

func TestLocalPeerAuthKeys_NoSigningKey(t *testing.T) {
	keys, err := localPeerAuthKeys(&CombinedConfig{})
	require.NoError(t, err)
	assert.Empty(t, keys.Ed25519, "without a signing key no bound token is issued, so none is verified")
}

func TestEnsurePeerAuthSigningKey(t *testing.T) {
	cfgWith := func(path string) *CombinedConfig {
		cfg := &CombinedConfig{}
		cfg.Server.PeerAuth.SigningKeyFile = path
		return cfg
	}

	t.Run("missing file is generated", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "peer_auth.pem")
		require.NoError(t, EnsurePeerAuthSigningKey(context.Background(), cfgWith(path)))

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1, "the temporary file must be removed")
		assert.Equal(t, "peer_auth.pem", entries[0].Name())

		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the private key must be readable by the owner only")

		key, err := peerauth.LoadSigningKeyFile(path)
		require.NoError(t, err, "the generated key must load as Management loads it")
		keys, err := localPeerAuthKeys(cfgWith(path))
		require.NoError(t, err)
		assert.Equal(t, []peerauth.KeyID{peerauth.Ed25519KeyID(key.Public().(ed25519.PublicKey))}, keys.KeyIDs(),
			"the local Relay and Signal must verify with the generated key")
	})

	t.Run("existing file is kept", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "peer_auth.pem")
		require.NoError(t, EnsurePeerAuthSigningKey(context.Background(), cfgWith(path)))
		before, err := os.ReadFile(path)
		require.NoError(t, err)

		require.NoError(t, EnsurePeerAuthSigningKey(context.Background(), cfgWith(path)))
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, before, after, "an existing key must never be replaced, or every issued token stops verifying")
	})

	t.Run("parent is not a directory", func(t *testing.T) {
		notADir := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(notADir, nil, 0o600))
		path := filepath.Join(notADir, "peer_auth.pem")
		assert.Error(t, EnsurePeerAuthSigningKey(context.Background(), cfgWith(path)), "a key that cannot be created must fail startup")
	})
}

func TestPeerAuthHostnamesConfig(t *testing.T) {
	unsetSecretEnvs(t)
	path := writeSecretEnvConfig(t, "relay-secret", "")
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	content = append(content, []byte("  peerAuth:\n    hostnames: [netbranch.example.com, relay.example.com]\n")...)
	require.NoError(t, os.WriteFile(path, content, 0o600))

	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	assert.Equal(t, []string{"netbranch.example.com", "relay.example.com"}, cfg.Server.PeerAuth.Hostnames,
		"server.peerAuth.hostnames must reach the local Relay and Signal")
}
