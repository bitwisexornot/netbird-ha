// signal_key_unix_test.go | combined/cmd/signal_key_unix_test.go | rev 3.0.0
//go:build unix

package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/bitwisexornot/netbranch/shared/peerauth"
	"github.com/stretchr/testify/require"
)

func TestSignalHASharedSigningKey(t *testing.T) {
	dir := t.TempDir()
	cfg := &CombinedConfig{}
	cfg.Server.SignalHAConfigFile = filepath.Join(dir, "ha.yaml")
	cfg.Server.PeerAuth.Required = true
	path := filepath.Join(dir, "issuer.pem")
	cfg.Server.PeerAuth.SigningKeyFile = path
	require.ErrorContains(t, EnsurePeerAuthSigningKey(t.Context(), cfg), "preprovisioned")
	require.NoFileExists(t, path)
	require.NoError(t, os.WriteFile(path, []byte("broken"), 0600))
	require.ErrorContains(t, EnsurePeerAuthSigningKey(t.Context(), cfg), "Ed25519")
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	data, err := peerauth.MarshalSigningKeyPEM(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0600))
	require.NoError(t, EnsurePeerAuthSigningKey(t.Context(), cfg))
	require.NoError(t, os.Chmod(path, 0644))
	require.Error(t, EnsurePeerAuthSigningKey(t.Context(), cfg))
	require.NoError(t, os.Chmod(path, 0400))
	require.NoError(t, EnsurePeerAuthSigningKey(t.Context(), cfg))
	cfg.Server.PeerAuth.SigningKeyFile = path + ".link"
	require.NoError(t, os.Symlink(path, cfg.Server.PeerAuth.SigningKeyFile))
	require.Error(t, EnsurePeerAuthSigningKey(t.Context(), cfg))
}
