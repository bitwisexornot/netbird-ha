package http

import (
	"context"
	"github.com/bitwisexornot/netbranch/management/server/http/middleware/bypass"
	"net/http"

	"github.com/gorilla/mux"

	"github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/domain/manager"

	"github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/accesslogs"
	"github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/proxytoken"
	"github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/service"
	reverseproxymanager "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/service/manager"

	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map"
	"github.com/bitwisexornot/netbranch/management/internals/modules/agentnetwork"
	agentnetworkhandlers "github.com/bitwisexornot/netbranch/management/internals/modules/agentnetwork/handlers"
	"github.com/bitwisexornot/netbranch/management/internals/modules/zones"
	zonesManager "github.com/bitwisexornot/netbranch/management/internals/modules/zones/manager"
	"github.com/bitwisexornot/netbranch/management/internals/modules/zones/records"
	recordsManager "github.com/bitwisexornot/netbranch/management/internals/modules/zones/records/manager"
	"github.com/bitwisexornot/netbranch/management/server/account"
	"github.com/bitwisexornot/netbranch/management/server/settings"

	"github.com/bitwisexornot/netbranch/management/server/permissions"

	"github.com/bitwisexornot/netbranch/management/server/geolocation"
	nbgroups "github.com/bitwisexornot/netbranch/management/server/groups"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/accounts"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/dns"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/events"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/groups"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/instance"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/networks"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/peers"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/policies"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/routes"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/setup_keys"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/users"
	nbinstance "github.com/bitwisexornot/netbranch/management/server/instance"
	nbnetworks "github.com/bitwisexornot/netbranch/management/server/networks"
	"github.com/bitwisexornot/netbranch/management/server/networks/resources"
	"github.com/bitwisexornot/netbranch/management/server/networks/routers"
)

// NewAPIHandler creates the Management service HTTP API handler registering all the available endpoints.
func NewAPIHandler(_ context.Context, router *mux.Router, accountManager account.Manager, networksManager nbnetworks.Manager,
	resourceManager resources.Manager, routerManager routers.Manager, groupsManager nbgroups.Manager, LocationManager geolocation.Geolocation,
	permissionsManager permissions.Manager, settingsManager settings.Manager, zManager zones.Manager, rManager records.Manager,
	networkMapController network_map.Controller, serviceManager service.Manager,
	reverseProxyDomainManager *manager.Manager, reverseProxyAccessLogsManager accesslogs.Manager,
	agentNetworkManager agentnetwork.Manager, proxyTokenRevocationGuard proxytoken.RevocationGuard,
) (http.Handler, error) {
	// Liveness only. Do not disclose account, version or provisioning state.
	if err := bypass.AddBypassPath("/api/health/management"); err != nil {
		return nil, err
	}
	router.HandleFunc("/health/management", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}).Methods(http.MethodGet)
	instanceManager := nbinstance.NewManager()
	accounts.AddEndpoints(accountManager, settingsManager, router)
	peers.AddEndpoints(accountManager, router, networkMapController, permissionsManager)
	users.AddEndpoints(accountManager, router)
	setup_keys.AddEndpoints(accountManager, router)
	policies.AddEndpoints(accountManager, LocationManager, router)
	policies.AddPostureCheckEndpoints(accountManager, LocationManager, router)
	policies.AddLocationsEndpoints(accountManager, LocationManager, permissionsManager, router)
	groups.AddEndpoints(accountManager, router)
	routes.AddEndpoints(accountManager, router)
	dns.AddEndpoints(accountManager, router)
	events.AddEndpoints(accountManager, router)
	networks.AddEndpoints(networksManager, resourceManager, routerManager, groupsManager, accountManager, router)
	zonesManager.RegisterEndpoints(router, zManager)
	recordsManager.RegisterEndpoints(router, rManager)
	if agentNetworkManager != nil {
		agentnetworkhandlers.RegisterEndpoints(agentNetworkManager, router)
	}
	instance.AddVersionEndpoint(instanceManager, router)
	if serviceManager != nil && reverseProxyDomainManager != nil {
		reverseproxymanager.RegisterEndpoints(serviceManager, *reverseProxyDomainManager, reverseProxyAccessLogsManager, permissionsManager, router)
	}

	proxytoken.RegisterEndpoints(accountManager.GetStore(), permissionsManager, proxyTokenRevocationGuard, router)

	return router, nil
}
