// foreground_windows.go|client/internal/portal/foreground_windows.go|rev 2.0.0
//go:build windows

package portal

import (
	"context"
	"golang.org/x/sys/windows"
	"os"
)

// Only the active local console may approve a human enrollment.
func foregroundProbe(ctx context.Context) (func() bool, func(), error) {
	dll := windows.NewLazySystemDLL("user32.dll")
	open := dll.NewProc("OpenInputDesktop")
	closeDesktop := dll.NewProc("CloseDesktop")
	var session uint32
	if open.Find() != nil || closeDesktop.Find() != nil || windows.ProcessIdToSessionId(uint32(os.Getpid()), &session) != nil || session == 0 {
		return nil, nil, ErrStale
	}
	return func() bool {
		if ctx.Err() != nil || windows.WTSGetActiveConsoleSessionId() != session {
			return false
		}
		desktop, _, _ := open.Call(0, 0, 0x0100) // DESKTOP_SWITCHDESKTOP
		if desktop == 0 {
			return false
		}
		closed, _, _ := closeDesktop.Call(desktop)
		return closed != 0
	}, func() {}, nil
}
