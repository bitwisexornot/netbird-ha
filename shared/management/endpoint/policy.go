// policy.go|shared/management/endpoint/policy.go|rev 2.1.0

// Package endpoint defines deterministic generation-two installation proofs.
package endpoint

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/netip"
	"sort"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	pb "google.golang.org/protobuf/proto"

	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
)

var ErrPolicy = errors.New("invalid endpoint policy")

const Version = 1

func ValidDigest(d []byte) bool {
	return len(d) == sha256.Size && !bytes.Equal(d, make([]byte, sha256.Size))
}

func Hello(h *rpc.EndpointHello) bool {
	return h.GetVersion() == Version && ValidDigest(h.Connection) && ValidDigest(h.Boot) && len(h.ProtoReflect().GetUnknown()) == 0
}

func Digest(x pb.Message) []byte {
	b, err := (pb.MarshalOptions{Deterministic: true}).Marshal(x)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(b)
	return sum[:]
}

type Host struct {
	Key       string
	Addresses []netip.Addr
}

// Snapshot accepts only fully described policies for directly addressed
// peers. The digest covers the ordered map after expansion, including rules.
func Snapshot(m *rpc.NetworkMap, local string) ([]Host, []byte, error) {
	if m == nil || len(m.Routes) != 0 || len(m.RemotePeers) > 4096 ||
		m.FirewallRulesIsEmpty != (len(m.FirewallRules) == 0) ||
		m.RoutesFirewallRulesIsEmpty != (len(m.RoutesFirewallRules) == 0) ||
		m.RemotePeersIsEmpty != (len(m.RemotePeers) == 0) {
		return nil, nil, ErrPolicy
	}
	seen := make(map[netip.Addr]bool)
	keys := map[string]bool{local: true}
	hosts := make([]Host, 0, len(m.RemotePeers))
	for _, r := range m.RemotePeers {
		key, e := wgtypes.ParseKey(r.GetWgPubKey())
		if e != nil || key == (wgtypes.Key{}) || key.String() != r.WgPubKey || keys[r.WgPubKey] || len(r.AllowedIps) < 1 || len(r.AllowedIps) > 2 {
			return nil, nil, ErrPolicy
		}
		keys[r.WgPubKey] = true
		h := Host{Key: r.WgPubKey}
		for _, raw := range r.AllowedIps {
			p, e := netip.ParsePrefix(raw)
			if e != nil || p.String() != raw || !p.IsSingleIP() || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() || seen[p.Addr()] {
				return nil, nil, ErrPolicy
			}
			seen[p.Addr()] = true
			h.Addresses = append(h.Addresses, p.Addr())
		}
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Key < hosts[j].Key })
	sum := Digest(m)
	if !ValidDigest(sum) {
		return nil, nil, ErrPolicy
	}
	return hosts, sum, nil
}
