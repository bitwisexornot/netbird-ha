// direct_linux.go|client/internal/leaseguard/direct_linux.go|rev 2.1.0
//go:build linux && !android

package leaseguard

import (
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type direct struct {
	index     uint32
	members   map[netip.Addr]time.Time
	until     time.Time
	remaining time.Duration
	rules     []family
}

type family struct {
	nf            uint8
	start, length uint32
	active        *nftables.Set
	expired       []*nftables.Set
	cutoff        []uint64
}

// AllowPeers checks the current WireGuard cryptokey routing table before
// issuing host-only grants. Missing peers stay closed until the next refresh.
// An unexpected mapping or a failed installation closes the entire interface.
func (g *Gate) AllowPeers(until time.Time, remaining time.Duration, local string, peers []Peer) (err error) {
	if g == nil || g.lock == nil {
		return errGate
	}
	defer func() {
		if err != nil && g.Suspend() != nil {
			// Never classify an enforcement failure as an elapsed window.
			err = errGate
		}
	}()
	intf, err := net.InterfaceByName(g.name)
	if err != nil {
		return errGate
	}
	client, err := wgctrl.New()
	if err != nil {
		return errGate
	}
	defer client.Close()
	dev, err := client.Device(g.name)
	if err != nil || dev.Type != wgtypes.LinuxKernel || dev.PublicKey.String() != local || dev.PublicKey == (wgtypes.Key{}) || len(peers) > 4096 {
		return errGate
	}
	expected := map[netip.Addr]string{}
	ends := map[string]time.Time{}
	for _, p := range peers {
		key, e := wgtypes.ParseKey(p.Key)
		_, dup := ends[p.Key]
		if e != nil || key == (wgtypes.Key{}) || key.String() != p.Key || p.Key == local || dup || len(p.Addresses) == 0 || len(p.Addresses) > 2 {
			return errGate
		}
		ends[p.Key] = p.Until
		for _, a := range p.Addresses {
			if !a.IsGlobalUnicast() || a.Is4In6() || a.Zone() != "" || expected[a] != "" {
				return errGate
			}
			expected[a] = p.Key
		}
	}
	policy := &direct{index: uint32(intf.Index), members: map[netip.Addr]time.Time{}}
	for _, peer := range dev.Peers {
		for _, ip := range peer.AllowedIPs {
			ones, bits := ip.Mask.Size()
			addr, ok := netip.AddrFromSlice(ip.IP)
			addr = addr.Unmap()
			if !ok || bits != addr.BitLen() || ones != bits || expected[addr] != peer.PublicKey.String() {
				return errGate
			}
			policy.members[addr] = ends[expected[addr]]
		}
	}
	policy.until = until.Add(-250 * time.Millisecond)
	policy.remaining = min(remaining-250*time.Millisecond, time.Until(policy.until))
	if policy.remaining < time.Millisecond {
		return ErrPolicyWindow
	}
	if policy.remaining > 15*time.Second {
		return errGate
	}
	return g.install(policy.until, policy.remaining, policy)
}

// Each timed set enforces elapsed time independently of the process. Wall
// deadlines use one extra set per earlier second, bounding rule count by
// the short issuer horizon instead of the number of peers.
func (p *direct) build(conn *nftables.Conn, table *nftables.Table) error {
	for _, f := range []family{{nf: unix.NFPROTO_IPV4, start: 12, length: 4}, {nf: unix.NFPROTO_IPV6, start: 8, length: 16}} {
		kind, name := nftables.TypeIPAddr, "hosts4"
		if f.length == 16 {
			kind, name = nftables.TypeIP6Addr, "hosts6"
		}
		f.active = &nftables.Set{Table: table, Name: name, KeyType: kind, HasTimeout: true}
		var entries []nftables.SetElement
		earlier := map[int64][]nftables.SetElement{}
		for addr, end := range p.members {
			if addr.Is4() != (f.length == 4) || end.IsZero() {
				continue
			}
			stop := end.Truncate(time.Second).Add(-250 * time.Millisecond)
			ttl := min(p.remaining, time.Until(stop), time.Until(p.until))
			if ttl < time.Millisecond {
				continue
			}
			entry := nftables.SetElement{Key: addr.AsSlice(), Timeout: ttl}
			entries = append(entries, entry)
			if stop.Before(p.until) {
				earlier[stop.UnixNano()] = append(earlier[stop.UnixNano()], nftables.SetElement{Key: entry.Key})
			}
		}
		if len(earlier) > 16 {
			return errGate
		}
		if err := conn.AddSet(f.active, entries); err != nil {
			return err
		}
		var times []int64
		for n := range earlier {
			times = append(times, n)
		}
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		for i, n := range times {
			s := &nftables.Set{Table: table, Name: name + "_" + string(rune('a'+i)), KeyType: kind}
			if err := conn.AddSet(s, earlier[n]); err != nil {
				return err
			}
			f.expired = append(f.expired, s)
			f.cutoff = append(f.cutoff, uint64(n))
		}
		p.rules = append(p.rules, f)
	}
	return nil
}

func (p *direct) restrict(conn *nftables.Conn, t *nftables.Table, c *nftables.Chain, key expr.MetaKey, name, marker []byte) {
	// Never allow forwarding via a direct endpoint, including hairpin traffic.
	drop := func(checks ...expr.Any) {
		rules := []expr.Any{&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: name}}
		rules = append(rules, checks...)
		rules = append(rules, &expr.Verdict{Kind: expr.VerdictDrop})
		conn.AddRule(&nftables.Rule{Table: t, Chain: c, Exprs: rules, UserData: marker})
	}
	if c.Name == "guard_forward" {
		drop()
		return
	}
	index := expr.MetaKeyIIF
	if key == expr.MetaKeyOIFNAME {
		index = expr.MetaKeyOIF
	}
	drop(&expr.Meta{Key: index, Register: 1}, &expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(p.index)})
	for _, f := range p.rules {
		offset := f.start
		if key == expr.MetaKeyOIFNAME {
			offset += f.length
		}
		load := func(s *nftables.Set, invert bool) []expr.Any {
			return []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{f.nf}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: f.length},
				&expr.Lookup{SourceRegister: 1, SetID: s.ID, SetName: s.Name, Invert: invert}}
		}
		drop(load(f.active, true)...)
		for i, s := range f.expired {
			drop(append(load(s, false),
				&expr.Meta{Key: nftMetaTimeNS, Register: 1},
				&expr.Byteorder{SourceRegister: 1, DestRegister: 2, Op: expr.ByteorderHton, Len: 8, Size: 8},
				&expr.Cmp{Op: expr.CmpOpGte, Register: 2, Data: binaryutil.BigEndian.PutUint64(f.cutoff[i])})...)
		}
	}
}
