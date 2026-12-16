//go:build !windows

package dns

import (
	"net"

	"github.com/bitwisexornot/netbranch/client/iface/device"
	"github.com/bitwisexornot/netbranch/client/iface/wgaddr"
	"github.com/bitwisexornot/netbranch/client/iface/wgbackend"
)

// WGIface defines subset methods of interface required for manager
type WGIface interface {
	Name() string
	Address() wgaddr.Address
	ToInterface() *net.Interface
	IsUserspaceBind() bool
	GetFilter() device.PacketFilter
	GetDevice() *device.FilteredDevice
	GetNet() *wgbackend.NetstackNet
}
