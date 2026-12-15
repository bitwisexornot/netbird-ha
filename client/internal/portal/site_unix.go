// site_unix.go | client/internal/portal/site_unix.go | rev 1.0.0
//go:build !windows && !js && !android && !ios

package portal

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"syscall"
)

func paths(context.Context) (string, string, error) {
	u, err := user.Current()
	if err != nil || !filepath.IsAbs(u.HomeDir) {
		return "", "", ErrSite
	}
	return "/etc/netbird-portal/portal.json", filepath.Join(u.HomeDir, ".netbird-portal"), nil
}
func protected(file string) bool {
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		return false
	}
	for p := file; ; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil || st.Mode()&022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
		if p == file && !st.Mode().IsRegular() || p != file && !st.IsDir() {
			return false
		}
		if p == "/" {
			return true
		}
	}
}
func privateDirectory(dir string) bool {
	st, err := os.Lstat(dir)
	return err == nil && st.IsDir() && st.Mode()&077 == 0 && int(st.Sys().(*syscall.Stat_t).Uid) == os.Geteuid()
}
