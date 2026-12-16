// secure_linux.go|management/server/mcptrust/secure_linux.go|rev 3.0.0
package mcptrust

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func owned(info os.FileInfo) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && (s.Uid == 0 || s.Uid == uint32(os.Geteuid())) && (info.IsDir() || s.Nlink == 1)
}
func secureOpen(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
func lock(dir string) (func(), error) {
	if !absolute(dir) || !parents(dir) {
		return nil, errDenied
	}
	f, e := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, errDenied
	}
	st, e := f.Stat()
	if e != nil || st.Mode().Perm() != 0700 || !owned(st) || syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		_ = f.Close()
		return nil, errDenied
	}
	return func() { _ = f.Close() }, nil
}

// The delivery login can write one untrusted input directory. It has no
// write access to Management's profile, rollback floor or suspension latch.
func feedDir(path string, uid uint32, writer bool) bool {
	if uid == 0 || !parents(filepath.Dir(path)) || (writer && uint32(os.Geteuid()) != uid) {
		return false
	}
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0750 || st.Mode()&os.ModeSetgid == 0 {
		return false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && s.Uid == uid && s.Gid != 0
}
func sharedState(path string, uid uint32) ([]byte, error) {
	parent := filepath.Dir(path)
	if !absolute(path) || !feedDir(parent, uid, false) {
		return nil, errDenied
	}
	d, err := os.Lstat(parent)
	if err != nil {
		return nil, errDenied
	}
	f, err := secureOpen(path)
	if err != nil {
		return nil, errDenied
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0640 || info.Size() < 1 || info.Size() > 65536 {
		return nil, errDenied
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Uid != uid || st.Gid != d.Sys().(*syscall.Stat_t).Gid {
		return nil, errDenied
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, errDenied
	}
	return raw, nil
}
