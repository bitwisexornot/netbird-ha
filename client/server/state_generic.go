//go:build !linux || android

package server

import (
	"github.com/bitwisexornot/netbranch/client/internal/dns"
	"github.com/bitwisexornot/netbranch/client/internal/routemanager/systemops"
	"github.com/bitwisexornot/netbranch/client/internal/statemanager"
	"github.com/bitwisexornot/netbranch/client/ssh/config"
)

// registerStates registers all states that need crash recovery cleanup.
func registerStates(mgr *statemanager.Manager) {
	mgr.RegisterState(&dns.ShutdownState{})
	mgr.RegisterState(&systemops.ShutdownState{})
	mgr.RegisterState(&config.ShutdownState{})
}
