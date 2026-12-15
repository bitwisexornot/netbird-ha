// listener_linux_test.go|proxy/internal/resource/listener_linux_test.go|rev 2.0.0
package resource

import (
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"testing"
)

func TestListenerDevice(t *testing.T) {
	// A loopback test uses the actual socket option without requiring an enrolled
	// peer. Production policy requires an exact overlay IP and two live leases.
	l := Listener{Device: "lo", Address: netip.MustParseAddrPort("127.0.0.1:0")}
	ln, e := l.Listen(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	raw, e := ln.(*net.TCPListener).SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	var bound string
	if err := raw.Control(func(fd uintptr) { bound, e = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE) }); err != nil || e != nil || bound != "lo" {
		t.Fatalf("device isolation failed %q", bound)
	}
	l.Device = "nbha-absent"
	if ln, e = l.Listen(t.Context()); e == nil {
		ln.Close()
		t.Fatal("missing interface fallback")
	}
}
