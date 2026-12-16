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
	return "/etc/netbranch-portal/portal.json", filepath.Join(u.HomeDir, ".netbranch-portal"), nil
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
		if p == file && (st.Sys().(*syscall.Stat_t).Nlink != 1 || (file == "/usr/bin/zenity" && st.Mode().Perm() != 0755) || (file != "/usr/bin/zenity" && (st.Mode().Perm() != 0644 || filepath.Dir(file) != "/etc/netbranch-portal"))) {
			return false
		}
		if p == "/etc/netbranch-portal" && st.Mode().Perm() != 0755 {
			return false
		}
		if p == "/" {
			return true
		}
	}
}
func privateDirectory(dir string) bool {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return false
	}
	for p := dir; ; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode()&022 != 0 {
			return false
		}
		owner := int(st.Sys().(*syscall.Stat_t).Uid)
		if (owner != 0 && owner != os.Geteuid()) || p == dir && (st.Mode().Perm() != 0700 || owner != os.Geteuid()) {
			return false
		}
		if p == "/" {
			return true
		}
	}
}
