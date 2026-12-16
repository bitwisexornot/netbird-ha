// key_wrap_windows.go | client/internal/profilemanager/key_wrap_windows.go | rev 1.0.0
//go:build windows

package profilemanager

import (
	"golang.org/x/sys/windows"
	"unsafe"
)

// DPAPI user scope is the interactive owner or the service account. Never
// select machine scope, which would allow another local user to unwrap keys.
func wrapKeys(b []byte, seal bool) ([]byte, error) {
	if len(b) == 0 || len(b) > 1<<20 {
		return nil, ErrIdentityQuarantined
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	var err error
	if seal {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, ErrIdentityQuarantined
	}
	if out.Data == nil {
		return nil, ErrIdentityQuarantined
	}
	buf := unsafe.Slice(out.Data, out.Size)
	result := append([]byte(nil), buf...)
	clear(buf)
	if _, err = windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(out.Data)))); err != nil {
		clear(result)
		return nil, ErrIdentityQuarantined
	}
	return result, nil
}
