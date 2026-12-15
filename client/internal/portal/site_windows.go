// site_windows.go | client/internal/portal/site_windows.go | rev 1.0.0
//go:build windows

package portal

import (
	"context"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"unsafe"
)

func paths(context.Context) (string, string, error) {
	program, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", "", err
	}
	app, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	return filepath.Join(program, "NetBird-Portal", "portal.json"), filepath.Join(app, "NetBird-Portal"), err
}

const fileDeleteChild = 0x0040

func trustedACL(path string, private bool) bool {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil {
		return false
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	trusted := func(sid *windows.SID) bool {
		return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || private && sid.Equals(current.User.Sid)
	}
	if !trusted(owner) {
		return false
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil {
		return false
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return false
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		if !trusted((*windows.SID)(unsafe.Pointer(&ace.SidStart))) && (private || ace.Mask&(windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA|windows.FILE_WRITE_ATTRIBUTES|windows.FILE_WRITE_EA|windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER|windows.GENERIC_ALL|windows.GENERIC_WRITE|fileDeleteChild) != 0) {
			return false
		}
	}
	return true
}
func protected(file string) bool {
	path, _, err := paths(context.Background())
	if err != nil || filepath.Dir(file) != filepath.Dir(path) {
		return false
	}
	info, err := os.Lstat(file)
	return err == nil && info.Mode().IsRegular() && trustedACL(file, false) && trustedACL(filepath.Dir(file), false)
}
func privateDirectory(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.IsDir() && trustedACL(path, true)
}
