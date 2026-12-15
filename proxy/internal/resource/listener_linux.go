// listener_linux.go|proxy/internal/resource/listener_linux.go|rev 2.0.0
package resource

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func (l *Listener) Listen(ctx context.Context) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, fd syscall.RawConn) error {
		var bindErr error
		if e := fd.Control(func(n uintptr) {
			bindErr = unix.SetsockoptString(int(n), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, l.Device)
		}); e != nil {
			return e
		}
		return bindErr
	}}
	return lc.Listen(ctx, "tcp4", l.Address.String())
}
