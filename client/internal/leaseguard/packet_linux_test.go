// packet_linux_test.go|client/internal/leaseguard/packet_linux_test.go|rev 2.1.0
//go:build linux && !android && integration

package leaseguard

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Run in a fresh network namespace. Never alter the guest's normal interfaces.
var packetWorker = flag.Bool("lease-packet-worker", false, "internal child of TestKernelLeasePackets")

func requireIsolatedGuest(t *testing.T) {
	t.Helper()
	marker, err := os.Stat("/run/netbranch-qemu-stage01")
	if os.Geteuid() != 0 || err != nil || !marker.Mode().IsRegular() || marker.Mode().Perm() != 0600 {
		t.Skip("requires the marked, disposable root QEMU fixture")
	}
	vm, err := exec.Command("systemd-detect-virt", "--vm").Output()
	if err != nil || (strings.TrimSpace(string(vm)) != "qemu" && strings.TrimSpace(string(vm)) != "kvm") {
		t.Skip("requires QEMU")
	}
	self, e1 := os.Stat("/proc/self/ns/net")
	init, e2 := os.Stat("/proc/1/ns/net")
	if e1 != nil || e2 != nil || os.SameFile(self, init) {
		t.Fatal("use unshare --net to isolate this fixture")
	}
}

func TestKernelLeaseWorker(t *testing.T) {
	if !*packetWorker {
		t.Skip("only invoked as a subprocess by TestKernelLeasePackets")
	}
	requireIsolatedGuest(t)
	gate, err := New("wgleased")
	if err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(6 * time.Second)
	if err := gate.Allow(time.Now().Add(40*time.Second), time.Until(end)); err != nil {
		t.Fatal(err)
	}
	// Deliberately disappear without cleanup. A kernel timer has to revoke access.
	fmt.Println(end.UnixNano())
	os.Exit(0)
}

func checked(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func runIP(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %v: %v %s", args, err, out)
	}
}

type wgPair struct {
	local, remote *net.UDPConn
	v6            *wgPair
}

func configurePair(t *testing.T, ctl *wgctrl.Client, name string, subnet, port int) wgPair {
	return connectFixture(t, ctl, name, subnet, port, false, false)
}

func connectFixture(t *testing.T, ctl *wgctrl.Client, name string, subnet, port int, additional, dual bool) wgPair {
	t.Helper()
	keys := [2]wgtypes.Key{}
	ips := [2]net.IP{net.IPv4(10, 239, byte(subnet), 1), net.IPv4(10, 239, byte(subnet), 2)}
	ip6 := [2]net.IP{net.ParseIP(fmt.Sprintf("fd42:239:%x::1", subnet)), net.ParseIP(fmt.Sprintf("fd42:239:%x::2", subnet))}
	devices := [2]string{name, name + "peer"}
	for i := range devices {
		k, err := wgtypes.GeneratePrivateKey()
		checked(t, err)
		keys[i] = k
	}
	if additional {
		existing, err := ctl.Device(name)
		checked(t, err)
		keys[0] = existing.PrivateKey
	}
	for i, dev := range devices {
		// Both encrypted UDP sockets are born in the outer, loopback-only
		// namespace. The peer interface will move into a second namespace.
		if !additional || i == 1 {
			runIP(t, "link", "add", dev, "type", "wireguard")
		}
		listen := port + i
		cfg := wgtypes.Config{PrivateKey: &keys[i], ListenPort: &listen, ReplacePeers: true, Peers: []wgtypes.PeerConfig{{
			PublicKey:  keys[1-i].PublicKey(),
			Endpoint:   &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port + 1 - i},
			AllowedIPs: []net.IPNet{{IP: ips[1-i], Mask: net.CIDRMask(32, 32)}},
		}}}
		if dual {
			cfg.Peers[0].AllowedIPs = append(cfg.Peers[0].AllowedIPs, net.IPNet{IP: ip6[1-i], Mask: net.CIDRMask(128, 128)})
		}
		if additional && i == 0 {
			cfg.ReplacePeers = false
			cfg.PrivateKey = nil
			cfg.ListenPort = nil
		}
		if additional && i == 1 {
			existing, err := ctl.Device(name)
			checked(t, err)
			cfg.Peers[0].Endpoint.Port = existing.ListenPort
		}
		checked(t, ctl.ConfigureDevice(dev, cfg))
	}
	var six *wgPair
	if dual {
		six = &wgPair{}
	}
	bind := func(i int) *net.UDPConn {
		runIP(t, "addr", "add", ips[i].String()+"/30", "dev", devices[i])
		runIP(t, "link", "set", devices[i], "up")
		if dual {
			runIP(t, "-6", "addr", "add", ip6[i].String()+"/126", "dev", devices[i], "nodad")
			v6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: ip6[i], Port: port + 300})
			checked(t, err)
			t.Cleanup(func() { _ = v6.Close() })
			if i == 0 {
				six.local = v6
			} else {
				six.remote = v6
			}
		}
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ips[i], Port: port + 300})
		checked(t, err)
		t.Cleanup(func() { _ = sock.Close() })
		return sock
	}
	local := bind(0)
	runtime.LockOSThread()
	host, err := os.Open("/proc/thread-self/ns/net")
	checked(t, err)
	defer host.Close()
	defer func() {
		// Do not release a modified OS thread into the test runtime.
		checked(t, unix.Setns(int(host.Fd()), unix.CLONE_NEWNET))
		runtime.UnlockOSThread()
	}()
	checked(t, unix.Unshare(unix.CLONE_NEWNET))
	peer, err := os.Open("/proc/thread-self/ns/net")
	checked(t, err)
	defer peer.Close()
	checked(t, unix.Setns(int(host.Fd()), unix.CLONE_NEWNET))
	remoteIf, err := netlink.LinkByName(devices[1])
	checked(t, err)
	checked(t, netlink.LinkSetNsFd(remoteIf, int(peer.Fd())))
	checked(t, unix.Setns(int(peer.Fd()), unix.CLONE_NEWNET))
	runIP(t, "link", "set", "lo", "up")
	remote := bind(1)
	return wgPair{local, remote, six}
}

func packets(t *testing.T, p wgPair, allow bool) {
	t.Helper()
	if p.v6 != nil {
		packets(t, *p.v6, allow)
	}
	for i, out := range []*net.UDPConn{p.local, p.remote} {
		in := p.remote
		if i == 1 {
			in = p.local
		}
		payload := []byte(strconv.FormatInt(time.Now().UnixNano(), 10))
		_, err := out.WriteToUDP(payload, in.LocalAddr().(*net.UDPAddr))
		if allow || !(errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)) {
			checked(t, err)
		}
		timeout := 400 * time.Millisecond
		if allow {
			timeout = 2500 * time.Millisecond
		}
		checked(t, in.SetReadDeadline(time.Now().Add(timeout)))
		buf := make([]byte, 128)
		n, who, err := in.ReadFromUDP(buf)
		if !allow {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("direction %d received %d bytes on a closed lease, err %v", i, n, err)
			}
			continue
		}
		checked(t, err)
		if string(buf[:n]) != string(payload) || who.String() != out.LocalAddr().String() {
			t.Fatal("unexpected packet or sender")
		}
	}
}

func TestKernelLeasePackets(t *testing.T) {
	requireIsolatedGuest(t)
	ifaces, err := net.Interfaces()
	checked(t, err)
	if len(ifaces) != 1 || ifaces[0].Name != "lo" {
		t.Fatal("requires an empty loopback-only network namespace")
	}
	runIP(t, "link", "set", "lo", "up")
	ctl, err := wgctrl.New()
	checked(t, err)
	defer ctl.Close()
	active := configurePair(t, ctl, "wgleased", 1, 27400)
	control := configurePair(t, ctl, "wgcontrol", 2, 27500)
	packets(t, active, true)
	packets(t, control, true)
	gate, err := New("wgleased")
	checked(t, err)
	packets(t, active, false)
	checked(t, gate.Allow(time.Now().Add(10*time.Second), 20*time.Second))
	packets(t, active, true)
	checked(t, gate.Close())
	packets(t, active, false)
	packets(t, control, true)
	t.Log("explicit withdrawal blocked both directions and preserved the independent peer")
	exe, err := os.Executable()
	checked(t, err)
	out, err := exec.Command(exe, "-test.run=^TestKernelLeaseWorker$", "-lease-packet-worker").CombinedOutput()
	if err != nil {
		t.Fatalf("grant writer failed: %v: %s", err, out)
	}
	nanos, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	checked(t, err)
	end := time.Unix(0, nanos)
	packets(t, active, true)
	observed := time.Now()
	if !observed.Before(end) {
		t.Fatal("no pre-deadline observation")
	}
	time.Sleep(time.Until(end))
	packets(t, active, false)
	packets(t, control, true)
	t.Logf("after writer exit, bidirectional PASS at %d ms before the elapsed bound and both directions blocked at the bound", end.Sub(observed).Milliseconds())
	restored, err := New("wgleased")
	checked(t, err)
	defer restored.Close()
	packets(t, active, false)
	checked(t, restored.Allow(time.Now().Add(3*time.Second), 30*time.Second))
	packets(t, active, true)
	time.Sleep(3100 * time.Millisecond)
	packets(t, active, false)
	packets(t, control, true)
	t.Log("wall deadline held after renewal and independent peer still passes traffic")
}

func TestIndependentPeerPackets(t *testing.T) {
	requireIsolatedGuest(t)
	ifaces, err := net.Interfaces()
	checked(t, err)
	if len(ifaces) != 1 || ifaces[0].Name != "lo" {
		t.Fatal("isolated fixture required")
	}
	runIP(t, "link", "set", "lo", "up")
	ctl, err := wgctrl.New()
	checked(t, err)
	defer ctl.Close()
	name := "wgtimed"
	gate, err := New(name)
	checked(t, err)
	defer gate.Close()
	first := connectFixture(t, ctl, name, 3, 27400, false, true)
	second := connectFixture(t, ctl, name, 4, 27500, true, true)
	dev, err := ctl.Device(name)
	checked(t, err)
	if len(dev.Peers) != 2 {
		t.Fatal("fixture missing peer")
	}
	var a, b Peer
	for _, r := range dev.Peers {
		rule := Peer{Key: r.PublicKey.String()}
		firstIP := false
		for _, host := range r.AllowedIPs {
			ip := netip.MustParseAddr(host.IP.String())
			rule.Addresses = append(rule.Addresses, ip)
			firstIP = firstIP || ip.String() == "10.239.3.2"
		}
		if len(rule.Addresses) != 2 {
			t.Fatal("dual-stack peer required")
		}
		if firstIP {
			a = rule
		} else {
			b = rule
		}
	}
	packets(t, first, false)
	packets(t, second, false)
	a.Until = time.Now().Add(6 * time.Second).Truncate(time.Second)
	b.Until = time.Now().Add(14 * time.Second).Truncate(time.Second)
	checked(t, gate.AllowPeers(b.Until, 14*time.Second, dev.PublicKey.String(), []Peer{a, b}))
	packets(t, first, true)
	packets(t, second, true)
	before := time.Now()
	time.Sleep(time.Until(a.Until.Add(-1500 * time.Millisecond)))
	for time.Until(a.Until) > 650*time.Millisecond {
		packets(t, first, true)
		before = time.Now()
		time.Sleep(50 * time.Millisecond)
	}
	if !before.Before(a.Until) {
		t.Fatal("no live peer before early deadline")
	}
	time.Sleep(time.Until(a.Until))
	packets(t, first, false)
	packets(t, second, true)
	t.Logf("two-way IPv4 and IPv6 same-interface cutoff, last successful sample %d ms before early deadline, unrelated peer live", a.Until.Sub(before).Milliseconds())
	a.Until = time.Time{}
	checked(t, gate.AllowPeers(b.Until, time.Until(b.Until), dev.PublicKey.String(), []Peer{a, b}))
	packets(t, first, false)
	packets(t, second, true)
	if err := gate.AllowPeers(b.Until, 200*time.Millisecond, dev.PublicKey.String(), []Peer{a, b}); !errors.Is(err, ErrPolicyWindow) {
		t.Fatal("guarded cutoff not classified as elapsed", err)
	}
	packets(t, second, false)
	a.Addresses, b.Addresses = b.Addresses, a.Addresses
	if err := gate.AllowPeers(b.Until, time.Until(b.Until), dev.PublicKey.String(), []Peer{a, b}); err == nil || errors.Is(err, ErrPolicyWindow) {
		t.Fatal("accepted swapped cryptokey mapping")
	}
	if err := gate.AllowPeers(b.Until, 200*time.Millisecond, dev.PublicKey.String(), []Peer{a, b}); err == nil || errors.Is(err, ErrPolicyWindow) {
		t.Fatal("swapped cryptokey mapping was accepted or classified as timeout")
	}
	packets(t, second, false)
}
