// secret_file_test.go | relay/cmd/secret_file_test.go | rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStage06RelayAuthSecretFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("protected credential files require Unix permissions")
	}
	const syntheticSecret = "relay-file-only-secret-marker"
	path := filepath.Join(t.TempDir(), "relay.secret")
	require.NoError(t, os.WriteFile(path, []byte(syntheticSecret+"\r\n"), 0o600))
	cfg := Config{ExposedAddress: "relay.example.test:443", AuthSecretFile: path}
	require.NoError(t, cfg.Validate())
	secret, err := cfg.legacyAuthSecret()
	require.NoError(t, err)
	assert.Equal(t, syntheticSecret, secret)

	cfg.AuthSecret = "inline-test-marker"
	require.ErrorContains(t, cfg.Validate(), "mutually exclusive")
	cfg.AuthSecret = ""
	cfg.PeerAuthRequired = true
	require.ErrorContains(t, cfg.Validate(), "mutually exclusive")
	cfg.PeerAuthRequired = false

	link := filepath.Join(filepath.Dir(path), "symlink.secret")
	require.NoError(t, os.Symlink(path, link))
	cfg.AuthSecretFile = link
	_, err = cfg.legacyAuthSecret()
	require.ErrorContains(t, err, "cannot open protected input")
	assert.NotContains(t, err.Error(), syntheticSecret)

	cfg.AuthSecretFile = path
	require.NoError(t, os.Chmod(path, 0o644))
	_, err = cfg.legacyAuthSecret()
	require.ErrorContains(t, err, "private input requires mode")
	require.NoError(t, os.Chmod(path, 0o600))
	require.NoError(t, os.WriteFile(path, []byte(syntheticSecret+"\nsecond\n"), 0o600))
	_, err = cfg.legacyAuthSecret()
	require.ErrorContains(t, err, "one nonempty line")
	assert.NotContains(t, err.Error(), syntheticSecret)
}
