// main_linux.go|proxy/cmd/roster/main_linux.go|rev 2.1.0
// Command roster exposes only peer keys for recent exact /32 routes on one
// Linux kernel WireGuard interface. It has no access to proxy credentials.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const socket = "/run/netbird-ha-roster/peer.sock"

func evidence(d *wgtypes.Device, local, remote netip.Addr, now time.Time) []byte {
	if d == nil || d.Type != wgtypes.LinuxKernel || d.PublicKey == (wgtypes.Key{}) || !local.Is4() || !remote.Is4() || local == remote {
		return nil
	}
	var match wgtypes.Key
	for _, peer := range d.Peers {
		for _, prefix := range peer.AllowedIPs {
			bits, total := prefix.Mask.Size()
			if !prefix.Contains(net.IP(remote.AsSlice())) {
				continue
			}
			// Reject overlapping routes even when one exact /32 exists.
			// A protected caller cannot simultaneously be a subnet router.
			if bits != 32 || total != 32 || len(peer.AllowedIPs) != 1 {
				return nil
			}
			age := now.Sub(peer.LastHandshakeTime)
			if age < 0 || age > 180*time.Second || match != (wgtypes.Key{}) || peer.PublicKey == (wgtypes.Key{}) || peer.PublicKey == d.PublicKey {
				return nil
			}
			match = peer.PublicKey
		}
	}
	if match == (wgtypes.Key{}) {
		return nil
	}
	result := make([]byte, 68)
	copy(result, local.AsSlice())
	copy(result[4:], d.PublicKey[:])
	copy(result[36:], match[:])
	return result
}

func lookup(name string, addr netip.Addr, client *wgctrl.Client) []byte {
	device, e := net.InterfaceByName(name)
	if e != nil || device.Flags&net.FlagUp == 0 {
		return nil
	}
	addrs, e := device.Addrs()
	if e != nil {
		return nil
	}
	var local netip.Addr
	for _, a := range addrs {
		prefix, e := netip.ParsePrefix(a.String())
		if e != nil || !prefix.Addr().Is4() {
			continue
		}
		if local.IsValid() {
			return nil
		}
		local = prefix.Addr()
	}
	d, e := client.Device(name)
	if e != nil {
		return nil
	}
	defer clear(d.PrivateKey[:])
	for i := range d.Peers {
		clear(d.Peers[i].PresharedKey[:])
	}
	return evidence(d, local, addr, time.Now())
}

func serve(c net.Conn, name string, client *wgctrl.Client) {
	defer c.Close()
	if c.SetDeadline(time.Now().Add(300*time.Millisecond)) != nil {
		return
	}
	var raw [4]byte
	if _, e := io.ReadFull(c, raw[:]); e != nil {
		return
	}
	result := lookup(name, netip.AddrFrom4(raw), client)
	if len(result) == 68 {
		if n, err := c.Write(result); err != nil || n != len(result) {
			return
		}
	}
}

func run(name string) error {
	if !regexp.MustCompile("^[a-zA-Z0-9_-]{1,15}$").MatchString(name) {
		return errors.New("invalid device")
	}
	client, e := wgctrl.New()
	if e != nil {
		return e
	}
	defer client.Close()
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if e != nil {
		return e
	}
	defer ln.Close()
	if e = os.Chmod(socket, 0660); e != nil {
		return e
	}
	for {
		c, e := ln.Accept()
		if e != nil {
			return e
		}
		serve(c, name, client)
	}
}
func main() {
	device := flag.String("device", "", "approved kernel WireGuard device")
	flag.Parse()
	if flag.NArg() != 0 || run(*device) != nil {
		fmt.Fprintln(os.Stderr, "local roster unavailable")
		os.Exit(1)
	}
}
