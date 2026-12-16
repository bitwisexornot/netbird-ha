package common

import (
	"sync/atomic"
	"time"

	"github.com/bitwisexornot/netbranch/client/firewall/manager"
	"github.com/bitwisexornot/netbranch/client/internal/dns"
	"github.com/bitwisexornot/netbranch/client/internal/peer"
	"github.com/bitwisexornot/netbranch/client/internal/peerstore"
	"github.com/bitwisexornot/netbranch/client/internal/routemanager/fakeip"
	"github.com/bitwisexornot/netbranch/client/internal/routemanager/iface"
	"github.com/bitwisexornot/netbranch/client/internal/routemanager/refcounter"
	"github.com/bitwisexornot/netbranch/route"
)

type HandlerParams struct {
	Route                *route.Route
	RouteRefCounter      *refcounter.RouteRefCounter
	AllowedIPsRefCounter *refcounter.AllowedIPsRefCounter
	DnsRouterInterval    time.Duration
	StatusRecorder       *peer.Status
	WgInterface          iface.WGIface
	DnsServer            dns.Server
	PeerStore            *peerstore.Store
	UseNewDNSRoute       bool
	Firewall             manager.Manager
	FakeIPManager        *fakeip.Manager
	ForwarderPort        *atomic.Uint32
}
