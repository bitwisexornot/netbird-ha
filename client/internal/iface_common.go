package internal

import (
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bitwisexornot/netbranch/client/iface/configurer"
	"github.com/bitwisexornot/netbranch/client/iface/device"
	"github.com/bitwisexornot/netbranch/client/iface/udpmux"
	"github.com/bitwisexornot/netbranch/client/iface/wgaddr"
	"github.com/bitwisexornot/netbranch/client/iface/wgbackend"
	"github.com/bitwisexornot/netbranch/client/iface/wgproxy"
	"github.com/bitwisexornot/netbranch/monotime"
)

type wgIfaceBase interface {
	Create() error
	CreateOnAndroid(routeRange []string, ip string, domains []string) error
	RenewTun(fd int) error
	IsUserspaceBind() bool
	Name() string
	Address() wgaddr.Address
	ToInterface() *net.Interface
	Up() (*udpmux.UniversalUDPMuxDefault, error)
	UpdateAddr(newAddr wgaddr.Address) error
	GetProxy() wgproxy.Proxy
	UpdatePeer(peerKey string, allowedIps []netip.Prefix, keepAlive time.Duration, endpoint *net.UDPAddr, preSharedKey *wgtypes.Key) error
	RemoveEndpointAddress(key string, psk *wgtypes.Key) error
	RemovePeer(peerKey string) error
	AddAllowedIP(peerKey string, allowedIP netip.Prefix) error
	RemoveAllowedIP(peerKey string, allowedIP netip.Prefix) error
	Close() error
	SetFilter(filter device.PacketFilter) error
	GetFilter() device.PacketFilter
	GetDevice() *device.FilteredDevice
	GetWGDevice() *wgbackend.Device
	GetStats() (map[string]configurer.WGStats, error)
	GetNet() *wgbackend.NetstackNet
	FullStats() (*configurer.Stats, error)
	LastActivities() map[string]monotime.Time
	SetPresharedKey(peerKey string, psk wgtypes.Key, updateOnly bool) error
	MTU() uint16
}
