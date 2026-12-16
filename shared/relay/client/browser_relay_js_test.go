// browser_relay_js_test.go|shared/relay/client/browser_relay_js_test.go|rev 4.1.0
package client

import (
	"errors"
	"net/netip"
	"testing"
)

// A new connection may have replaced the home picked for an earlier offer.
func TestBrowserRejectsStaleHome(t *testing.T) {
	home := &Client{session: &session{instanceURL: &RelayAddr{addr: "rels://current.example:443"}}}
	m := Manager{relayClient: home}
	conn, err := m.OpenConn(t.Context(), "rels://previous.example:443", "remote", netip.MustParseAddr("192.0.2.2"))
	if conn != nil || !errors.Is(err, ErrRelayClientNotConnected) {
		t.Fatalf("browser tried to leave its home after reconnect: %v", err)
	}
}
