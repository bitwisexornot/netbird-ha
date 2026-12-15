// terminal_linux.go|client/internal/portal/terminal_linux.go|rev 2.0.0
//go:build linux && !android

package portal

import (
	"bytes"
	"context"
	"os"

	"golang.org/x/sys/unix"
)

// ReadHidden accepts one bounded line in canonical mode. Poll a nonblocking
// descriptor in the calling goroutine. No abandoned reader can consume the
// next prompt after cancellation, and no partial line is left in the queue.
func ReadHidden(ctx context.Context, input *os.File) (line []byte, err error) {
	fd := int(input.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	flags, err := unix.FcntlInt(input.Fd(), unix.F_GETFL, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	defer func() {
		if unix.SetNonblock(fd, flags&unix.O_NONBLOCK != 0) != nil {
			err = ErrInvalid
		}
	}()
	raw := *old
	raw.Lflag &^= unix.ECHO | unix.ECHONL
	raw.Lflag |= unix.ICANON | unix.ISIG
	raw.Iflag |= unix.ICRNL
	if err = unix.IoctlSetTermios(fd, unix.TCSETSF, &raw); err != nil {
		return nil, err
	}
	defer func() {
		if unix.IoctlSetTermios(fd, unix.TCSETSF, old) != nil {
			err = ErrInvalid
		}
	}()
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var buf [1026]byte
	defer clear(buf[:])
	for ctx.Err() == nil {
		n, err := unix.Poll(fds, 75)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			continue
		}
		if fds[0].Revents != unix.POLLIN {
			return nil, ErrInvalid
		}
		n, err = unix.Read(fd, buf[:])
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if err != nil || n <= 0 || n >= len(buf) {
			return nil, ErrInvalid
		}
		payload, ok := bytes.CutSuffix(buf[:n], []byte{'\n'})
		if !ok {
			return nil, ErrInvalid
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return append([]byte(nil), payload...), nil
	}
	return nil, ctx.Err()
}
