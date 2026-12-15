// owner_unix.go|management/server/issuerstate/transport/owner_unix.go|rev 2.0.0
//go:build unix

package transport

import (
	"os"
	"syscall"
)

func owned(f os.FileInfo) bool {
	stat, ok := f.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid()))
}
