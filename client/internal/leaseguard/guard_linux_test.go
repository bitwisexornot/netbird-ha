// guard_linux_test.go|client/internal/leaseguard/guard_linux_test.go|rev 2.0.0
//go:build linux && !android

package leaseguard

import (
	"net"
	"os"
	"testing"
	"time"
)

// This test temporarily blocks loopback only in an isolated network namespace.
// Use sudo unshare --net sh -c 'ip link set lo up && ./guard.test -test.v'.
func TestIsolatedKernelDeadline(t *testing.T) {
	me, err := os.Readlink("/proc/self/ns/net")
	init, err2 := os.Readlink("/proc/1/ns/net")
	if err != nil || err2 != nil || me == init || os.Geteuid() != 0 {
		t.Skip("requires isolated network namespace")
	}
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) != 1 || ifs[0].Name != "lo" {
		t.Skip("requires loopback-only namespace")
	}
	probe := func(want bool) {
		t.Helper()
		l, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		_ = l.SetDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := l.WriteTo([]byte("lease"), l.LocalAddr())
		got := false
		if n == 5 && err == nil {
			var b [6]byte
			n, _, err = l.ReadFrom(b[:])
			got = err == nil && string(b[:n]) == "lease"
		}
		if got != want {
			t.Fatalf("packet success %v expected %v: %v", got, want, err)
		}
	}
	probe(true)
	g, err := New("lo")
	if err != nil {
		t.Fatal("install", err)
	}
	defer g.Close()
	probe(false)
	if _, err = New("lo"); err == nil {
		t.Fatal("another process can take over")
	}
	if err = g.Allow(time.Now().Add(5*time.Second), time.Second); err != nil {
		t.Fatal("allow", err)
	}
	probe(true)
	time.Sleep(time.Second)
	probe(false)
	if err = g.Allow(time.Now().Add(time.Second), 5*time.Second); err != nil {
		t.Fatal("refresh", err)
	}
	probe(true)
	time.Sleep(time.Second)
	probe(false)
	if err = g.Allow(time.Now().Add(10*time.Second), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	probe(true)
	if err = g.Close(); err != nil {
		t.Fatal("close", err)
	}
	probe(false)
}
