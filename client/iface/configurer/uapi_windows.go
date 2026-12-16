package configurer

import (
	"net"

	"github.com/bitwisexornot/netbranch/client/iface/wgbackend"
)

func openUAPI(deviceName string) (net.Listener, error) {
	return wgbackend.UAPIListen(deviceName)
}
