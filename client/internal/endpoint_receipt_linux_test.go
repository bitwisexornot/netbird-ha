// endpoint_receipt_linux_test.go|client/internal/endpoint_receipt_linux_test.go|rev 4.2.0
//go:build linux && !android

package internal

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/client/internal/leaseguard"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Run only in a fresh loopback-only network namespace of the isolated guest.
// The actual nftables gate must deny packets immediately upon an unconfirmed
// receipt, regardless of the earlier signed and monotonic lease deadlines.
func TestInterruptedInstallationClosesKernelGate(t *testing.T) {
	me, e := os.Readlink("/proc/self/ns/net")
	init, e2 := os.Readlink("/proc/1/ns/net")
	ifs, e3 := net.Interfaces()
	if e != nil || e2 != nil || e3 != nil || me == init || os.Geteuid() != 0 || len(ifs) != 1 || ifs[0].Name != "lo" {
		t.Skip("requires isolated loopback-only root network namespace")
	}
	probe := func(want bool) {
		t.Helper()
		p, e := net.ListenPacket("udp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer p.Close()
		_ = p.SetDeadline(time.Now().Add(300 * time.Millisecond))
		n, e := p.WriteTo([]byte("x"), p.LocalAddr())
		got := false
		if n == 1 && e == nil {
			var b [1]byte
			n, _, e = p.ReadFrom(b[:])
			got = e == nil && n == 1 && b[0] == 'x'
		}
		if got != want {
			t.Fatalf("real kernel traffic = %t want %t", got, want)
		}
	}
	now := time.Now()
	l := newPeerLease()
	l.direct = true
	if !l.authorize(timestamppb.New(now.Add(time.Minute)), now.Add(12*time.Second).Unix(), true, now) {
		t.Fatal("lease initialization")
	}
	defer l.close()
	g, err := leaseguard.New("lo")
	if err != nil {
		t.Fatal(err)
	}
	l.gate = g
	l.ready = true
	if err := g.Allow(l.effective(), l.remainingNow()); err != nil {
		t.Fatal(err)
	}
	probe(true)
	bound := l.effective()
	if !l.interruptInstallation(true) || l.ready || l.expired || !l.effective().Equal(bound) {
		t.Fatal("temporary receipt advanced or retired signed policy")
	}
	probe(false)
	if l.interruptInstallation(false) || !l.expired || !l.retryDeadline(time.Now()).IsZero() {
		t.Fatal("explicit refusal allowed proof recovery")
	}
	probe(false)
}
