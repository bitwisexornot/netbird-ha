// peer.go|client/internal/leaseguard/peer.go|rev 2.1.0

package leaseguard

import (
	"errors"
	"net/netip"
	"time"
)

// ErrPolicyWindow means the verified map ran out of installation time.
// The gate was suspended. It conveys no permission to reuse that map.
var ErrPolicyWindow = errors.New("endpoint installation window elapsed")

// Peer is a direct WireGuard host grant. Zero deadline denotes a denied peer.
type Peer struct {
	Key       string
	Addresses []netip.Addr
	Until     time.Time
}
