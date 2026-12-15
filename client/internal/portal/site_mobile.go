// site_mobile.go | client/internal/portal/site_mobile.go | rev 1.0.0
//go:build android || ios || js

package portal

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
)

func paths(ctx context.Context) (string, string, error) {
	dir, _ := ctx.Value(mobileRoot{}).(string)
	if runtime.GOOS != "android" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || filepath.Base(dir) != "no_backup" || !privateDirectory(dir) {
		return "", "", ErrSite
	}
	return filepath.Join(dir, "portal.json"), filepath.Join(dir, "epochs"), nil
}
func protected(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode()&077 == 0 && filepath.Base(filepath.Dir(path)) == "no_backup" && privateDirectory(filepath.Dir(path))
}
func privateDirectory(dir string) bool {
	st, err := os.Lstat(dir)
	return err == nil && st.IsDir() && st.Mode()&077 == 0
}
