// main_linux_test.go|proxy/cmd/roster/main_linux_test.go|rev 2.1.0
package main

import (
	"bytes"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestKernelRoster(t *testing.T) {
	local := netip.MustParseAddr("100.89.0.9")
	caller := netip.MustParseAddr("100.89.0.14")
	now := time.Now()
	d := &wgtypes.Device{Type: wgtypes.LinuxKernel, PublicKey: wgtypes.Key{1}, Peers: []wgtypes.Peer{{PublicKey: wgtypes.Key{2}, LastHandshakeTime: now, AllowedIPs: []net.IPNet{{IP: caller.AsSlice(), Mask: net.CIDRMask(32, 32)}}}}}
	b := evidence(d, local, caller, now)
	if len(b) != 68 || !bytes.Equal(b[:4], local.AsSlice()) || !bytes.Equal(b[4:36], d.PublicKey[:]) || !bytes.Equal(b[36:], d.Peers[0].PublicKey[:]) {
		t.Fatal("peer binding")
	}
	if evidence(d, local, caller, now.Add(181*time.Second)) != nil || evidence(d, local, caller, now.Add(-time.Second)) != nil || evidence(d, local, local, now) != nil {
		t.Fatal("invalid time or source")
	}
	d.Peers = append(d.Peers, d.Peers[0])
	if evidence(d, local, caller, now) != nil {
		t.Fatal("ambiguous peer")
	}
	d.Peers = d.Peers[:1]
	d.Peers[0].AllowedIPs[0].Mask = net.CIDRMask(24, 32)
	if evidence(d, local, caller, now) != nil {
		t.Fatal("subnet route accepted")
	}
	d.Peers[0].AllowedIPs[0].Mask = net.CIDRMask(32, 32)
	overlap := net.IPNet{IP: net.ParseIP("100.89.0.0").To4(), Mask: net.CIDRMask(24, 32)}
	d.Peers[0].AllowedIPs = append(d.Peers[0].AllowedIPs, overlap)
	if evidence(d, local, caller, now) != nil {
		t.Fatal("additional subnet accepted")
	}
	d.Peers[0].AllowedIPs = d.Peers[0].AllowedIPs[:1]
	d.Peers = append(d.Peers, wgtypes.Peer{PublicKey: wgtypes.Key{3}, LastHandshakeTime: now, AllowedIPs: []net.IPNet{overlap}})
	if evidence(d, local, caller, now) != nil {
		t.Fatal("overlapping subnet accepted")
	}
	d.Peers = d.Peers[:1]
	d.Type = wgtypes.Userspace
	if evidence(d, local, caller, now) != nil {
		t.Fatal("userspace device")
	}
}
