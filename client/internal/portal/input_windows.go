// input_windows.go | client/internal/portal/input_windows.go | rev 1.0.0
//go:build windows

package portal

import (
	"context"
	"errors"
	"golang.org/x/sys/windows"
	"unsafe"
)

// CredUIPromptForCredentialsW uses a generic, non-persisting dialog and
// excludes certificate and password-manager substitution.
func Desktop(ctx context.Context, origin, subject string) (Credentials, error) {
	var c Credentials
	type ui struct {
		Size             uint32
		Parent           uintptr
		Message, Caption *uint16
		Banner           uintptr
	}
	dll := windows.NewLazySystemDLL("credui.dll")
	prompt := dll.NewProc("CredUIPromptForCredentialsW")
	if err := prompt.Find(); err != nil {
		return c, errors.New("secure Windows input unavailable")
	}
	target, _ := windows.UTF16PtrFromString(origin)
	title, _ := windows.UTF16PtrFromString("NetBird sign-in")
	var name [257]uint16
	var password [513]uint16
	defer clear(name[:])
	defer clear(password[:])
	for i, field := range []*string{&c.Password, &c.TOTP} {
		if err := ctx.Err(); err != nil {
			return Credentials{}, err
		}
		msg, _ := windows.UTF16PtrFromString(origin + "\nAccount " + subject + "\n" + []string{"Enter your username and password.", "Enter the one-time code in the password box, or leave it blank."}[i])
		info := ui{Message: msg, Caption: title}
		info.Size = uint32(unsafe.Sizeof(info))
		flags := uintptr(0x40000 | 0x80 | 0x2 | 0x8)
		if i > 0 {
			flags |= 0x100000
		}
		var save uint32
		rc, _, _ := prompt.Call(uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(target)), 0, 0, uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)), uintptr(unsafe.Pointer(&password[0])), uintptr(len(password)), uintptr(unsafe.Pointer(&save)), flags)
		if rc != 0 {
			return Credentials{}, errors.New("Windows credential prompt canceled or unavailable")
		}
		if i == 0 {
			c.Username = windows.UTF16ToString(name[:])
		}
		*field = windows.UTF16ToString(password[:])
		clear(password[:])
	}
	return c, nil
}
