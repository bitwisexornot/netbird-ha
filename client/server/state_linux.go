//go:build !android

package server

import (
	"github.com/bitwisexornot/netbranch/client/firewall/iptables"
	"github.com/bitwisexornot/netbranch/client/firewall/nftables"
	"github.com/bitwisexornot/netbranch/client/internal/dns"
	"github.com/bitwisexornot/netbranch/client/internal/routemanager/systemops"
	"github.com/bitwisexornot/netbranch/client/internal/statemanager"
	"github.com/bitwisexornot/netbranch/client/ssh/config"
	vncserver "github.com/bitwisexornot/netbranch/client/vnc/server"
)

// registerStates registers all states that need crash recovery cleanup.
func registerStates(mgr *statemanager.Manager) {
	mgr.RegisterState(&dns.ShutdownState{})
	mgr.RegisterState(&systemops.ShutdownState{})
	mgr.RegisterState(&nftables.ShutdownState{})
	mgr.RegisterState(&iptables.ShutdownState{})
	mgr.RegisterState(&config.ShutdownState{})
	// Virtual VNC sessions leave an X server and a desktop behind if the daemon
	// dies without stopping them.
	mgr.RegisterState(&vncserver.ShutdownState{})
}
