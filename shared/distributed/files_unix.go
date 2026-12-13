// files_unix.go|shared/distributed/files_unix.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.
//
//go:build unix

package distributed

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func readHAFile(path string, private bool, maximum int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("an absolute, normalized file path is required")
	}
	// Inspect the opened identity. Refuse final symlinks and avoid blocking on
	// a FIFO before verifying that the input is a regular file.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("cannot open protected input")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maximum {
		return nil, errors.New("input must be a bounded regular file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != uint32(os.Geteuid()) && stat.Uid != 0) {
		return nil, errors.New("input must be owned by the service account or root")
	}
	permissions := info.Mode().Perm()
	if private && permissions != 0o400 && permissions != 0o600 {
		return nil, errors.New("private input requires mode 0400 or 0600")
	}
	if permissions&0o022 != 0 {
		return nil, errors.New("input must be protected from group and other users writing")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		return nil, errors.New("cannot read bounded input")
	}
	return raw, nil
}
