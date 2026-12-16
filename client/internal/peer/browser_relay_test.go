// browser_relay_test.go|client/internal/peer/browser_relay_test.go|rev 4.1.0
package peer

import (
	"net/netip"
	"testing"
)

func TestBrowserRelaySelection(t *testing.T) {
	const a, b = "rels://a.example:443", "rels://b.example:443"
	ip := netip.MustParseAddr("192.0.2.5")
	approved := []string{a, b}
	for _, controller := range []bool{false, true} {
		remote := &OfferAnswer{RelaySrvAddress: b, RelaySrvIP: ip}
		addr, fallback := relayForOffer(a, remote, approved, controller, true)
		if addr != a || fallback.IsValid() {
			t.Fatalf("browser left its established relay under controller=%t", controller)
		}
		addr, fallback = relayForOffer(a, remote, approved, controller, false)
		if (controller && (addr != a || fallback.IsValid())) || (!controller && (addr != b || fallback != ip)) {
			t.Fatalf("unexpected native pair under controller=%t", controller)
		}
		remote.BrowserRelay = true
		addr, fallback = relayForOffer(a, remote, approved, controller, false)
		if addr != b || fallback.IsValid() {
			t.Fatalf("native did not join configured browser relay under controller=%t", controller)
		}
		for _, unapproved := range []string{"rels://other.example:443", "rels://b.example:443/extra", "rel://b.example:443"} {
			remote.RelaySrvAddress = unapproved
			addr, fallback = relayForOffer(a, remote, approved, controller, false)
			if addr != "" || fallback.IsValid() {
				t.Fatalf("accepted uncommissioned relay %q", unapproved)
			}
		}
		remote.RelaySrvAddress = "rel://b.example:443"
		if addr, _ := relayForOffer(a, remote, []string{remote.RelaySrvAddress}, controller, false); addr != "" {
			t.Fatal("accepted cleartext relay")
		}
	}
}
