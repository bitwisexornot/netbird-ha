// epoch.go|shared/auth/jwt/epoch.go|rev 1.0.0

package jwt

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

var ErrEpoch = errors.New("cannot confirm current signing key epoch")

// EpochStore atomically accepts only increasing epochs or an exact repeat of
// the current epoch and digest. Management must use the shared durable store.
type EpochStore interface {
	AcceptEpoch(ctx context.Context, issuer string, epoch int64, digest string) error
}

// NewFileEpochStore is for a single enrolled native client. It persists only
// the high-water mark. Every newly started verifier must fetch fresh public keys.
func NewFileEpochStore(path string) EpochStore {
	return &fileEpochStore{path: path}
}

type fileEpochStore struct {
	mu   sync.Mutex
	path string
}

func safePermissions(mode, forbidden os.FileMode) bool {
	return runtime.GOOS == "windows" || mode.Perm()&forbidden == 0
}

func validDigest(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func parseEpoch(text string) (int64, bool) {
	n, err := strconv.ParseInt(text, 10, 64)
	return n, err == nil && n > 0 && strconv.FormatInt(n, 10) == text
}

func (s *fileEpochStore) AcceptEpoch(ctx context.Context, issuer string, epoch int64, digest string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || !filepath.IsAbs(s.path) || filepath.Clean(s.path) != s.path ||
		!label(issuer, 512) || epoch <= 0 || !validDigest(digest) {
		return ErrEpoch
	}
	parent := filepath.Dir(s.path)
	dir, err := os.Lstat(parent)
	if err != nil || !dir.IsDir() || !safePermissions(dir.Mode(), 0022) {
		return ErrEpoch
	}
	// A second client process or an interrupted update must fail closed.
	// Operators must reconcile a stale lock with the issuer before clearing it.
	lock := s.path + ".lock"
	if err := os.Mkdir(lock, 0700); err != nil {
		return ErrEpoch
	}
	defer os.Remove(lock)

	data, err := readProtected(s.path, 1024, 0077)
	switch {
	case err == nil:
		line, complete := strings.CutSuffix(string(data), "\n")
		fields := strings.Split(line, " ")
		if !complete || len(fields) != 3 || fields[0] != issuer || !validDigest(fields[2]) {
			return ErrEpoch
		}
		current, ok := parseEpoch(fields[1])
		if !ok || epoch < current || (epoch == current && digest != fields[2]) {
			return ErrEpoch
		}
		if epoch == current {
			return nil
		}
	case !errors.Is(err, os.ErrNotExist):
		return ErrEpoch
	}

	temp, err := os.CreateTemp(parent, ".epoch-*")
	if err != nil {
		return ErrEpoch
	}
	defer os.Remove(temp.Name())
	line := issuer + " " + strconv.FormatInt(epoch, 10) + " " + digest + "\n"
	_, err = temp.WriteString(line)
	if err == nil {
		err = temp.Sync()
	}
	if temp.Close() != nil || err != nil || os.Rename(temp.Name(), s.path) != nil {
		return ErrEpoch
	}
	if runtime.GOOS != "windows" {
		d, err := os.Open(parent)
		if err != nil {
			return ErrEpoch
		}
		defer d.Close()
		if d.Sync() != nil {
			return ErrEpoch
		}
	}
	return nil
}
