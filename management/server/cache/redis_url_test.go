// redis_url_test.go|management/server/cache/redis_url_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package cache

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResolveRedisURL(t *testing.T) {
	t.Setenv(RedisStoreEnvVar, "redis://127.0.0.1:6379/0")
	legacy, err := ResolveRedisURL("")
	require.NoError(t, err)
	require.Equal(t, "redis://127.0.0.1:6379/0", legacy)

	if runtime.GOOS == "windows" {
		t.Skip("private credential mode checks require POSIX permissions")
	}

	dir := t.TempDir()
	file := filepath.Join(dir, "redis.url")
	addr := "redis://user:synthetic-secret@127.0.0.1:6380/2"
	require.NoError(t, os.WriteFile(file, []byte(addr+"\n"), 0600))

	actual, err := ResolveRedisURL(file)
	require.NoError(t, err)
	require.Equal(t, addr, actual)

	link := filepath.Join(dir, "link.url")
	require.NoError(t, os.Symlink(file, link))
	_, err = ResolveRedisURL(link)
	require.Error(t, err)
	_, err = ResolveRedisURL("redis.url")
	require.Error(t, err)

	require.NoError(t, os.Chmod(file, 0644))
	_, err = ResolveRedisURL(file)
	require.Error(t, err)
	require.NoError(t, os.Chmod(file, 0400))

	require.NoError(t, os.Chmod(file, 0600))
	require.NoError(t, os.WriteFile(file, []byte("http://user:synthetic-secret@127.0.0.1:6380/2"), 0600))
	_, err = ResolveRedisURL(file)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "synthetic-secret")

	require.NoError(t, os.WriteFile(file, []byte(strings.Repeat("x", maxRedisURLBytes+1)), 0600))
	_, err = ResolveRedisURL(file)
	require.Error(t, err)
}
