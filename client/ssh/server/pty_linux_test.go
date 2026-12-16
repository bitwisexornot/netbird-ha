// pty_linux_test.go|client/ssh/server/pty_linux_test.go|rev 4.1.0
//go:build linux && !android

package server

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
)

func TestIdlePTYRevocationAfterResize(t *testing.T) {
	// Exercise the kernel terminal rather than a mock stream. Keep a second
	// session open to verify the hangup is scoped to the revoked master.
	open := func() (*ptyManager, *bufio.Reader, <-chan error) {
		cmd := exec.Command("/bin/sh", "-c", "echo ready; read line || exit 17; echo done")
		size := &pty.Winsize{Rows: 30, Cols: 92}
		terminal, err := startSessionPTY(cmd, size)
		require.NoError(t, err)
		manager := newPtyManager(terminal)
		t.Cleanup(func() {
			_ = manager.Close()
			_ = cmd.Process.Kill()
		})
		wait := make(chan error, 1)
		go func() { wait <- cmd.Wait() }()
		require.NoError(t, manager.Setsize(&pty.Winsize{Rows: 25, Cols: 83}))
		require.NoError(t, terminal.SetReadDeadline(time.Now().Add(5*time.Second)))
		reader := bufio.NewReader(terminal)
		line, err := reader.ReadString('\n')
		require.NoError(t, err)
		require.Equal(t, "ready\r\n", line)
		require.NoError(t, terminal.SetReadDeadline(time.Time{}))
		return manager, reader, wait
	}
	first, reader, terminated := open()
	second, _, independent := open()
	read := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, reader); read <- err }()
	select {
	case err := <-read:
		t.Fatalf("idle PTY closed prematurely: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	require.NoError(t, first.Close())
	select {
	case err := <-read:
		require.ErrorIs(t, err, os.ErrClosed)
	case <-time.After(3 * time.Second):
		t.Fatal("terminal read still blocked after revocation")
	}
	select {
	case err := <-terminated:
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit)
		// A blocked slave read can return EOF before the kernel delivers
		// SIGHUP. In either case require a verified child exit.
		status := exit.Sys().(syscall.WaitStatus)
		require.True(t, status.Signal() == syscall.SIGHUP || exit.ExitCode() == 17)
	case <-time.After(3 * time.Second):
		t.Fatal("idle shell did not receive a hangup")
	}
	_, err := io.WriteString(second.File(), "continue\n")
	require.NoError(t, err)
	select {
	case err := <-independent:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("independent terminal did not complete")
	}
}
