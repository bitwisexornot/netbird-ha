// pty_linux.go|client/ssh/server/pty_linux.go|rev 4.1.0
//go:build linux && !android

package server

import (
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// The PTY library calls File.Fd for terminal setup and resizing. On an
// ordinary os.OpenFile handle that switches reads to blocking mode. A pending
// read then keeps the master alive after Close, leaving an idle PAM login
// running in its own session after SSH revocation. Wrap a nonblocking fd with
// os.NewFile so future resize ioctls preserve pollable, cancelable I/O.
func startSessionPTY(cmd *exec.Cmd, size *pty.Winsize) (*os.File, error) {
	master, slave, err := pty.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = master.Close() }()
	defer func() { _ = slave.Close() }()
	if err := pty.Setsize(master, size); err != nil {
		return nil, err
	}
	fd, err := unix.FcntlInt(master.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	terminal := os.NewFile(uintptr(fd), master.Name())
	if err := terminal.SetDeadline(time.Time{}); err != nil {
		_ = terminal.Close()
		return nil, err
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	cmd.SysProcAttr.Setctty = true
	if cmd.Stdin == nil {
		cmd.Stdin = slave
	}
	if cmd.Stdout == nil {
		cmd.Stdout = slave
	}
	if cmd.Stderr == nil {
		cmd.Stderr = slave
	}
	if err := cmd.Start(); err != nil {
		_ = terminal.Close()
		return nil, err
	}
	return terminal, nil
}
