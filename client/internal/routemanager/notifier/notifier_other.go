//go:build !android && !ios

package notifier

import (
	"net/netip"

	"github.com/bitwisexornot/netbranch/client/internal/listener"
	"github.com/bitwisexornot/netbranch/route"
)

type Notifier struct{}

func NewNotifier() *Notifier {
	return &Notifier{}
}

func (n *Notifier) SetListener(listener listener.NetworkChangeListener) {
	// Not used on non-mobile platforms
}

func (n *Notifier) NotifyRouteChange() {
	// Not used on non-mobile platforms
}

func (n *Notifier) OnNewRoutes(idMap route.HAMap) {
	// Not used on non-mobile platforms
}

func (n *Notifier) OnNewPrefixes(prefixes []netip.Prefix) {
	// Not used on non-mobile platforms
}

func (n *Notifier) BeginBatch() {
	// Not used on non-mobile platforms
}

func (n *Notifier) EndBatch() {
	// Not used on non-mobile platforms
}

func (n *Notifier) Close() {
	// unused
}
