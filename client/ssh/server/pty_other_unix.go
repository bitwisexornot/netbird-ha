// pty_other_unix.go|client/ssh/server/pty_other_unix.go|rev 4.1.0
//go:build unix && (!linux || android)

package server

import (
	"os"
	"os/exec"

	"github.com/creack/pty"
)

func startSessionPTY(cmd *exec.Cmd, size *pty.Winsize) (*os.File, error) {
	return pty.StartWithSize(cmd, size)
}
