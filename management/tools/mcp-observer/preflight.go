// preflight.go|management/tools/mcp-observer/preflight.go|rev 4.2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

// preflight checks local service dependencies under the effective service
// identity before accepting work. It never contacts an endpoint, signs a
// challenge or retains a key, trust pool, role or sample. PublishSocket
// remains the only source of authority and revalidates every request.
func preflight(path string) bool {
	var role struct {
		Version int    `json:"version"`
		Tool    string `json:"tool"`
		Scope   string `json:"scope"`
		Key     string `json:"keyFile"`
		Input   string `json:"input"`
		Source  string `json:"source,omitempty"`
	}
	data, err := deployment.Read(path)
	if err != nil || len(data) > 4096 || transport.Decode(data, &role) != nil || role.Version != 1 || !deployment.ValidHash(role.Scope) || role.Tool == "" || role.Input == "" || role.Key == role.Input {
		return false
	}
	seed, err := deployment.ReadSecret(role.Key)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return false
	}
	// Verify local signing capability on a fixed domain disjoint from wire
	// messages. The service exports neither a signature nor a startup result.
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	check := []byte("netbranch/mcp/observer/preflight")
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), check, ed25519.Sign(key, check)) {
		return false
	}
	// A live sample can be absent at boot. Only the static Signal pair needs
	// its trust material available before the socket starts accepting.
	if role.Source == "" {
		return true
	}
	if role.Source != "signal-pair" || role.Tool != "get_cluster_health" {
		return false
	}
	type endpoint struct {
		Address string `json:"address"`
		Leaf    string `json:"leafSHA256"`
	}
	var pair struct {
		Name string   `json:"serverName"`
		CA   string   `json:"caFile"`
		A    endpoint `json:"a"`
		B    endpoint `json:"b"`
	}
	data, err = deployment.Read(role.Input)
	if err != nil || len(data) > 4096 || transport.Decode(data, &pair) != nil || pair.Name == "" {
		return false
	}
	a, first := netip.ParseAddrPort(pair.A.Address)
	b, second := netip.ParseAddrPort(pair.B.Address)
	if first != nil || second != nil || !a.Addr().IsPrivate() || !b.Addr().IsPrivate() || a.Addr() == b.Addr() ||
		a.Port() == 0 || b.Port() == 0 || !deployment.ValidHash(pair.A.Leaf) || !deployment.ValidHash(pair.B.Leaf) || pair.A.Leaf == pair.B.Leaf {
		return false
	}
	data, err = deployment.Read(pair.CA)
	if err != nil || len(data) > 16384 || !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(data, []byte("-----BEGIN")) != 1 {
		return false
	}
	block, tail := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(tail) != 0 || len(block.Headers) != 0 {
		return false
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	return err == nil && ca.IsCA && !now.Before(ca.NotBefore) && now.Before(ca.NotAfter)
}
