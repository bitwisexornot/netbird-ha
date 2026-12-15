// owner_unix.go|management/server/issuerstate/transport/owner_unix.go|rev 2.1.0
//go:build unix

package transport

import (
	"os"
	"syscall"
)

func openRegular(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func owned(f os.FileInfo) bool {
	stat, ok := f.Sys().(*syscall.Stat_t)
	return ok && (f.IsDir() || stat.Nlink == 1) && (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid()))
}
