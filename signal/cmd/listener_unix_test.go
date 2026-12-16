// listener_unix_test.go|signal/cmd/listener_unix_test.go|rev 4.0.0

//go:build unix

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestListenerFile(t *testing.T) {
	host, err := listenerHost("", false)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", host)
	_, err = listenerHost("", true)
	require.Error(t, err)
	path := filepath.Join(t.TempDir(), "bind")
	for _, ip := range []string{"127.0.0.1", "::1", "192.0.2.8", "2001:db8::1"} {
		require.NoError(t, os.WriteFile(path, []byte(ip+"\n"), 0o600))
		host, err = listenerHost(path, true)
		require.NoError(t, err)
		require.Equal(t, ip, host)
	}
	for _, ip := range []string{"", "host.example", "0.0.0.0", "::", "::ffff:0.0.0.0", "fe80::1%lo", "::1\n::1", "127.0.0.1 ", "224.1.2.3", "255.255.255.255", "[::1]:443", "*"} {
		require.NoError(t, os.WriteFile(path, []byte(ip), 0o600))
		_, err = listenerHost(path, true)
		require.Error(t, err)
	}
	require.NoError(t, os.WriteFile(path, []byte("::1"), 0o600))
	require.NoError(t, os.Symlink(path, path+"-alias"))
	_, err = listenerHost(path+"-alias", true)
	require.Error(t, err)
	require.NoError(t, os.Chmod(path, 0o644)) //nolint:gosec // deliberate refusal case
	_, err = listenerHost(path, true)
	require.Error(t, err)
}

func TestChallengeListenerHost(t *testing.T) {
	address, err := challengeAddress("::1", defaultLetsencryptListenAddress)
	require.NoError(t, err)
	require.Equal(t, "[::1]:443", address)
	for _, bad := range []string{"0.0.0.0:443", "[::]:443", "host:443", "127.0.0.1:0", "127.0.0.1:65536", ":8000"} {
		_, err = challengeAddress("::1", bad)
		require.Error(t, err)
	}
}
