// endpoint_receipt_linux_test.go|client/internal/endpoint_receipt_linux_test.go|rev 4.2.0
//go:build linux && !android

package internal

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/client/internal/leaseguard"
	mgmProto "github.com/bitwisexornot/netbranch/shared/management/proto"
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
	for _, name := range []string{"queued map", "queued heartbeat", "shortened human cutoff"} {
		t.Run(name, func(t *testing.T) {
			l := newPeerLease()
			l.direct = true
			defer l.close()
			g, err := leaseguard.New("lo")
			if err != nil {
				t.Fatal(err)
			}
			l.gate = g
			now := time.Now()
			ts := timestamppb.New(now.Add(time.Minute))
			if !l.authorize(ts, now.Unix()+14, true, now) {
				t.Fatal("lease initialization")
			}
			m := &mgmProto.SyncResponse{SessionExpiresAt: ts, Endpoint: &mgmProto.EndpointFrame{}}
			if name == "queued map" {
				m.NetworkMap = &mgmProto.NetworkMap{RemotePeersIsEmpty: true, FirewallRulesIsEmpty: true, RoutesFirewallRulesIsEmpty: true}
				if !l.armInitialSync(now, l.bootStart) {
					t.Fatal("cannot arm initial wait")
				}
			} else {
				l.ready = true
				if err := g.Allow(l.effective(), l.remainingNow()); err != nil {
					t.Fatal(err)
				}
				probe(true)
			}
			if name == "shortened human cutoff" {
				m.SessionExpiresAt = timestamppb.New(now.Add(40 * time.Second))
			}
			wall, policy, initial := l.wall, l.policy, l.initialSyncUntil
			m.PolicyExpiresAt = time.Now().Unix() + 2
			m.Endpoint.Deadline = m.PolicyExpiresAt
			l.mu.Lock()
			started := make(chan struct{})
			outcome := make(chan [2]bool, 1)
			go func() {
				close(started)
				ok, queued := l.authorizeSync(m)
				outcome <- [2]bool{ok, queued}
			}()
			<-started
			time.Sleep(time.Until(time.Unix(m.PolicyExpiresAt, 0)))
			l.mu.Unlock()
			got := <-outcome
			probe(false)
			if name == "shortened human cutoff" {
				if got != [2]bool{} || !l.expired || l.policyTimedOut {
					t.Fatal("changed earlier cutoff treated as ordinary delay")
				}
				return
			}
			if got != [2]bool{false, true} || l.ready || l.expired || l.policyTimedOut ||
				l.initialSyncUntil != initial || l.wall != wall || l.policy != policy {
				t.Fatal("queued expiry changed an existing bound or installation state")
			}
			if !l.interruptInstallation(true) || l.ready || l.expired {
				t.Fatal("valid delayed frame could not suspend for a fresh stream")
			}
			probe(false)
			if l.interruptInstallation(false) || !l.expired || l.policyTimedOut {
				t.Fatal("explicit refusal became retryable")
			}
		})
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
