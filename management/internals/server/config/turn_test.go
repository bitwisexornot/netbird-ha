// turn_test.go|management/internals/server/config/turn_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build unix

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLoadTURNConfigFile(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "turn-secret")
	secret := "stage06-credential-fixture-0123456789"
	require.NoError(t, os.WriteFile(secretFile, []byte(secret+"\n"), 0o600))
	const settings = "secretFile: %s\ncredentialsTTL: 15m\nuris:\n  - turn:Coturn.Example.Test:3478\n  - turns:[2001:db8::8]:5349?transport=udp\n"
	source := filepath.Join(dir, "turn.yml")
	write := func(content string) {
		t.Helper()
		require.NoError(t, os.WriteFile(source, []byte(content), 0o600))
	}
	write(fmt.Sprintf(settings, secretFile))
	cfg := &Config{TURNConfigFile: source}
	require.NoError(t, cfg.LoadTURNConfig())
	require.True(t, cfg.TURNConfig.TimeBasedCredentials)
	require.Equal(t, 15*time.Minute, cfg.TURNConfig.CredentialsTTL.Duration)
	require.Equal(t, secret, cfg.TURNConfig.Secret)
	require.Equal(t, []*Host{
		{Proto: UDP, URI: "turn:coturn.example.test:3478?transport=udp"},
		{Proto: DTLS, URI: "turns:[2001:db8::8]:5349?transport=udp"},
	}, cfg.TURNConfig.Turns)

	t.Run("invalid_input_fails_closed", func(t *testing.T) {
		const draft = "secretFile: %s\ncredentialsTTL: %s\nuris: [%q]\n"
		for _, test := range []struct {
			name string
			yaml string
		}{
			{"unknown field", fmt.Sprintf(settings, secretFile) + "password: " + secret + "\n"},
			{"multiple documents", fmt.Sprintf(settings, secretFile) + "---\nnew: document\n"},
			{"short TTL", fmt.Sprintf(draft, secretFile, "1s", "turn:coturn.test:3478")},
			{"STUN URL", fmt.Sprintf(draft, secretFile, "15m", "stun:coturn.test:3478")},
			{"URI user information", fmt.Sprintf(draft, secretFile, "15m", "turn:secret@coturn.test:3478")},
			{"duplicate URI parameter", fmt.Sprintf(draft, secretFile, "15m", "turn:coturn.test?transport=udp&transport=tcp")},
			{"invalid port", fmt.Sprintf(draft, secretFile, "15m", "turn:coturn.test:65536")},
			{"no URI", fmt.Sprintf("secretFile: %s\ncredentialsTTL: 15m\nuris: []\n", secretFile)},
		} {
			t.Run(test.name, func(t *testing.T) {
				write(test.yaml)
				failed := &Config{TURNConfigFile: source}
				err := failed.LoadTURNConfig()
				require.Error(t, err)
				require.NotContains(t, err.Error(), secret)
				require.Nil(t, failed.TURNConfig)
			})
		}
	})
	t.Run("protected_file_modes", func(t *testing.T) {
		write(fmt.Sprintf(settings, secretFile))
		require.NoError(t, os.Chmod(secretFile, 0o640))
		require.Error(t, (&Config{TURNConfigFile: source}).LoadTURNConfig())
		require.NoError(t, os.Chmod(secretFile, 0o600))
		linked := filepath.Join(dir, "linked.yml")
		require.NoError(t, os.Symlink(source, linked))
		require.Error(t, (&Config{TURNConfigFile: linked}).LoadTURNConfig())
	})
	t.Run("legacy_inline", func(t *testing.T) {
		legacy := &TURNConfig{Secret: secret}
		cfg := &Config{TURNConfig: legacy}
		require.NoError(t, cfg.LoadTURNConfig())
		require.Same(t, legacy, cfg.TURNConfig)
		cfg.TURNConfigFile = source
		require.Error(t, cfg.LoadTURNConfig())
	})
}
