// owner_linux.go|management/server/deployment/owner_linux.go|rev 2.0.0

package deployment

import (
	"os"
	"syscall"
)

func owned(i os.FileInfo, file, secret bool) bool {
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == 0 || secret && st.Uid == uint32(os.Geteuid())) && (!file || st.Nlink == 1)
}
