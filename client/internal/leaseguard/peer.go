// peer.go|client/internal/leaseguard/peer.go|rev 2.1.0

package leaseguard

import (
	"net/netip"
	"time"
)

// Peer is a direct WireGuard host grant. Zero deadline denotes a denied peer.
type Peer struct {
	Key       string
	Addresses []netip.Addr
	Until     time.Time
}
