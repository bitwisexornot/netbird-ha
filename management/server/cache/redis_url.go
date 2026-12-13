// redis_url.go|management/server/cache/redis_url.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package cache

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/redis/go-redis/v9"
)

const maxRedisURLBytes = 4096

// ResolveRedisURL reads a configured credential file, or retains the legacy
// environment lookup if no file was selected. Errors omit the credential.
func ResolveRedisURL(file string) (string, error) {
	if file == "" {
		return GetAddrFromEnv(), nil
	}
	if !filepath.IsAbs(file) {
		return "", errors.New("Redis cache URL file requires an absolute path")
	}
	before, err := os.Lstat(file)
	if err != nil || !privateRedisFile(before) {
		return "", errors.New("Redis cache URL file must be a private regular file")
	}

	reader, err := os.Open(file)
	if err != nil {
		return "", errors.New("cannot open Redis cache URL file")
	}
	defer reader.Close()
	opened, err := reader.Stat()
	if err != nil || !privateRedisFile(opened) || !os.SameFile(before, opened) {
		return "", errors.New("Redis cache URL file changed during open")
	}

	raw, err := io.ReadAll(io.LimitReader(reader, maxRedisURLBytes+1))
	if err != nil || len(raw) > maxRedisURLBytes {
		return "", errors.New("cannot read bounded Redis cache URL file")
	}

	address := strings.TrimSpace(string(raw))
	if address == "" || strings.ContainsAny(address, "\x00\r\n") {
		return "", errors.New("Redis cache URL file requires one nonempty URL")
	}
	if _, err := redis.ParseURL(address); err != nil {
		return "", errors.New("invalid URL in Redis cache URL file")
	}
	return address, nil
}

func privateRedisFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 && info.Size() <= maxRedisURLBytes
}
