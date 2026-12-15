// packet_linux_test.go|client/internal/leaseguard/packet_linux_test.go|rev 2.0.0
//go:build linux && !android && integration

package leaseguard

import (
	"errors"
	"flag"
	"fmt"
	"net"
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
	marker, err := os.Stat("/run/netbird-ha-qemu-stage01")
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

type wgPair struct{ local, remote *net.UDPConn }

func configurePair(t *testing.T, ctl *wgctrl.Client, name string, subnet, port int) wgPair {
	t.Helper()
	keys := [2]wgtypes.Key{}
	ips := [2]net.IP{net.IPv4(10, 239, byte(subnet), 1), net.IPv4(10, 239, byte(subnet), 2)}
	devices := [2]string{name, name + "peer"}
	for i := range devices {
		k, err := wgtypes.GeneratePrivateKey()
		checked(t, err)
		keys[i] = k
	}
	for i, dev := range devices {
		// Both encrypted UDP sockets are born in the outer, loopback-only
		// namespace. The peer interface will move into a second namespace.
		runIP(t, "link", "add", dev, "type", "wireguard")
		listen := port + i
		cfg := wgtypes.Config{PrivateKey: &keys[i], ListenPort: &listen, ReplacePeers: true, Peers: []wgtypes.PeerConfig{{
			PublicKey:  keys[1-i].PublicKey(),
			Endpoint:   &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port + 1 - i},
			AllowedIPs: []net.IPNet{{IP: ips[1-i], Mask: net.CIDRMask(32, 32)}},
		}}}
		checked(t, ctl.ConfigureDevice(dev, cfg))
	}
	bind := func(i int) *net.UDPConn {
		runIP(t, "addr", "add", ips[i].String()+"/30", "dev", devices[i])
		runIP(t, "link", "set", devices[i], "up")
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
	return wgPair{local, remote}
}

func packets(t *testing.T, p wgPair, allow bool) {
	t.Helper()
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
