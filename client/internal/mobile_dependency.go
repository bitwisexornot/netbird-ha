package internal

import (
	"net/netip"

	"github.com/bitwisexornot/netbranch/client/iface/device"
	"github.com/bitwisexornot/netbranch/client/internal/dns"
	"github.com/bitwisexornot/netbranch/client/internal/listener"
	"github.com/bitwisexornot/netbranch/client/internal/stdnet"
)

// MobileDependency collect all dependencies for mobile platform
type MobileDependency struct {
	// Android and iOS
	NetworkChangeListener listener.NetworkChangeListener

	// Android only
	TunAdapter       device.TunAdapter
	IFaceDiscover    stdnet.ExternalIFaceDiscover
	HostDNSAddresses []netip.AddrPort
	DnsReadyListener dns.ReadyListener

	//	iOS only
	DnsManager     dns.IosDnsManager
	FileDescriptor int32
	StateFilePath  string

	// TempDir is a writable directory for temporary files (e.g., debug bundle zip).
	// On Android, this should be set to the app's cache directory.
	TempDir string
}
