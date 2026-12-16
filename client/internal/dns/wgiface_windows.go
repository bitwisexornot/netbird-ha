package dns

import (
	"github.com/bitwisexornot/netbranch/client/iface/device"
	"github.com/bitwisexornot/netbranch/client/iface/wgaddr"
	"github.com/bitwisexornot/netbranch/client/iface/wgbackend"
)

// WGIface defines subset methods of interface required for manager
type WGIface interface {
	Name() string
	Address() wgaddr.Address
	IsUserspaceBind() bool
	GetFilter() device.PacketFilter
	GetDevice() *device.FilteredDevice
	GetNet() *wgbackend.NetstackNet
	GetInterfaceGUIDString() (string, error)
}
