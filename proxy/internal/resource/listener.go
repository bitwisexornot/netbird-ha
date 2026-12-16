// listener.go|proxy/internal/resource/listener.go|rev 2.0.0
package resource

import (
	"encoding/base64"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
)

// Listener uses the resident kernel peer, never an unleased ephemeral client.
// A separate least-scope local process reads kernel roster information.
type Listener struct {
	Account string
	Device  string
	Address netip.AddrPort
	Key     string
}

func (g *Gateway) Listener() (*Listener, error) {
	var result *Listener
	for _, target := range g.targets {
		p := target.policy
		addr, e := netip.ParseAddrPort(p.ListenerAddress)
		if e != nil {
			return nil, resourcegate.ErrDenied
		}
		v := Listener{p.Account, p.ListenerDevice, addr, p.ListenerKey}
		if result != nil && *result != v {
			return nil, resourcegate.ErrDenied
		}
		result = &v
	}
	if result == nil {
		return nil, resourcegate.ErrDenied
	}
	return result, nil
}

func (l *Listener) Lookup(remote netip.Addr) (string, bool) {
	if !remote.Is4() || remote == l.Address.Addr() {
		return "", false
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	conn, err := net.DialTimeout("unix", "/run/netbranch-roster/peer.sock", 250*time.Millisecond)
	if err != nil {
		return "", false
	}
	defer conn.Close()
	if conn.SetDeadline(deadline) != nil {
		return "", false
	}
	if n, err := conn.Write(remote.AsSlice()); err != nil || n != 4 {
		return "", false
	}
	var data [68]byte
	if _, err := io.ReadFull(conn, data[:]); err != nil {
		return "", false
	}
	var ip [4]byte
	copy(ip[:], data[:4])
	if netip.AddrFrom4(ip) != l.Address.Addr() || base64.StdEncoding.EncodeToString(data[4:36]) != l.Key {
		return "", false
	}
	key := base64.StdEncoding.EncodeToString(data[36:])
	if _, err := resourcegate.PeerHash(key); err != nil || key == l.Key {
		return "", false
	}
	return key, true
}
