// modules.go|management/internals/server/modules.go|rev 4.0.0

package server

import (
	"context"
	"errors"
	"fmt"

	log "github.com/sirupsen/logrus"

	"github.com/bitwisexornot/netbranch/management/internals/integrations"

	"github.com/bitwisexornot/netbranch/management/internals/modules/agentnetwork"
	"github.com/bitwisexornot/netbranch/management/internals/modules/peers"
	"github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/domain/manager"
	"github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/proxy"
	proxymanager "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/proxy/manager"
	"github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/service"
	nbreverseproxy "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/service/manager"
	"github.com/bitwisexornot/netbranch/management/internals/modules/zones"
	zonesManager "github.com/bitwisexornot/netbranch/management/internals/modules/zones/manager"
	"github.com/bitwisexornot/netbranch/management/internals/modules/zones/records"
	recordsManager "github.com/bitwisexornot/netbranch/management/internals/modules/zones/records/manager"
	"github.com/bitwisexornot/netbranch/management/server"
	"github.com/bitwisexornot/netbranch/management/server/account"
	"github.com/bitwisexornot/netbranch/management/server/geolocation"
	"github.com/bitwisexornot/netbranch/management/server/groups"
	"github.com/bitwisexornot/netbranch/management/server/networks"
	"github.com/bitwisexornot/netbranch/management/server/networks/resources"
	"github.com/bitwisexornot/netbranch/management/server/networks/routers"

	"github.com/bitwisexornot/netbranch/management/server/permissions"
	"github.com/bitwisexornot/netbranch/management/server/settings"
	"github.com/bitwisexornot/netbranch/management/server/store"
	"github.com/bitwisexornot/netbranch/management/server/users"
)

func (s *BaseServer) GeoLocationManager() geolocation.Geolocation {
	return s.geo
}

// Missing local data is safe only on installations with no geolocation
// requirement. Never evaluate a stored policy against yesterday's location.
func (s *BaseServer) initializeLocation(ctx context.Context) error {
	geo, err := geolocation.NewGeolocation(ctx, s.Config.Datadir, !s.disableGeoliteUpdate)
	if errors.Is(err, geolocation.ErrLocalUnavailable) {
		sql, ok := s.Store().(*store.SqlStore)
		if !ok {
			return errors.New("cannot review geolocation dependencies")
		}
		var required bool
		err = sql.GetDB().WithContext(ctx).Raw(`SELECT EXISTS(SELECT FROM posture_checks WHERE checks::jsonb -> 'GeoLocationCheck' IS NOT NULL)`).Scan(&required).Error
		if err != nil || required {
			return errors.New("install reviewed location databases before starting with a location policy")
		}
		log.Info("offline geolocation unavailable, location policies disabled")
		return nil
	}
	if err != nil {
		return fmt.Errorf("initialize location databases: %w", err)
	}
	s.geo = geo
	return nil
}

func (s *BaseServer) PermissionsManager() permissions.Manager {
	return Create(s, func() permissions.Manager {
		return permissions.NewManager(s.Store())
	})
}

func (s *BaseServer) UsersManager() users.Manager {
	return Create(s, func() users.Manager {
		return users.NewManager(s.Store())
	})
}

func (s *BaseServer) SettingsManager() settings.Manager {
	return Create(s, func() settings.Manager {
		extraSettingsManager := integrations.NewManager(s.EventStore())

		return settings.NewManager(s.Store(), s.UsersManager(), extraSettingsManager, s.PermissionsManager())
	})
}

func (s *BaseServer) PeersManager() peers.Manager {
	return Create(s, func() peers.Manager {
		manager := peers.NewManager(s.Store(), s.PermissionsManager(), s.PeerLiveness())
		s.AfterInit(func(s *BaseServer) {
			manager.SetNetworkMapController(s.NetworkMapController())
			manager.SetIntegratedPeerValidator(s.IntegratedValidator())
			manager.SetAccountManager(s.AccountManager())
		})
		return manager
	})
}

func (s *BaseServer) AccountManager() account.Manager {
	return Create(s, func() account.Manager {
		accountManager, err := server.BuildManager(context.Background(), s.Config, s.Store(), s.NetworkMapController(), s.JobManager(), nil, s.mgmtSingleAccModeDomain, s.EventStore(), s.GeoLocationManager(), s.userDeleteFromIDPEnabled, s.IntegratedValidator(), s.Metrics(), s.SettingsManager(), s.PermissionsManager(), s.Config.DisableDefaultPolicy, s.CacheStore(), s.PeerLiveness())
		if err != nil {
			log.Fatalf("failed to create account service: %v", err)
		}

		s.AfterInit(func(s *BaseServer) {
			accountManager.SetServiceManager(s.ServiceManager())
			accountManager.AddAccountDeletionHook(s.AgentNetworkManager().RemoveAccountGateway)
		})

		return accountManager
	})
}

func (s *BaseServer) GroupsManager() groups.Manager {
	return Create(s, func() groups.Manager {
		return groups.NewManager(s.Store(), s.PermissionsManager(), s.AccountManager())
	})
}

func (s *BaseServer) ResourcesManager() resources.Manager {
	return Create(s, func() resources.Manager {
		return resources.NewManager(s.Store(), s.PermissionsManager(), s.GroupsManager(), s.AccountManager(), s.ServiceManager())
	})
}

func (s *BaseServer) RoutesManager() routers.Manager {
	return Create(s, func() routers.Manager {
		return routers.NewManager(s.Store(), s.PermissionsManager(), s.AccountManager())
	})
}

func (s *BaseServer) NetworksManager() networks.Manager {
	return Create(s, func() networks.Manager {
		return networks.NewManager(s.Store(), s.PermissionsManager(), s.ResourcesManager(), s.RoutesManager(), s.AccountManager())
	})
}

func (s *BaseServer) AgentNetworkManager() agentnetwork.Manager {
	return Create(s, func() agentnetwork.Manager {
		mgr := agentnetwork.NewManager(
			s.Store(),
			s.PermissionsManager(),
			s.AccountManager(),
			s.ServiceProxyController(),
		)
		// Sweep expired agent-network access logs per account retention,
		// reusing the reverse-proxy cleanup interval config.
		mgr.StartAccessLogCleanup(
			context.Background(),
			s.Config.ReverseProxy.AccessLogCleanupIntervalHours,
		)
		return mgr
	})
}

func (s *BaseServer) ZonesManager() zones.Manager {
	return Create(s, func() zones.Manager {
		return zonesManager.NewManager(s.Store(), s.AccountManager(), s.PermissionsManager(), s.DNSDomain())
	})
}

func (s *BaseServer) RecordsManager() records.Manager {
	return Create(s, func() records.Manager {
		return recordsManager.NewManager(s.Store(), s.AccountManager(), s.PermissionsManager())
	})
}

func (s *BaseServer) ServiceManager() service.Manager {
	return Create(s, func() service.Manager {
		return nbreverseproxy.NewManager(s.Store(), s.AccountManager(), s.PermissionsManager(), s.ServiceProxyController(), s.ProxyManager(), s.ReverseProxyDomainManager())
	})
}

func (s *BaseServer) ProxyManager() proxy.Manager {
	return Create(s, func() proxy.Manager {
		manager, err := proxymanager.NewManager(s.Store(), s.Metrics().GetMeter())
		if err != nil {
			log.Fatalf("failed to create proxy manager: %v", err)
		}
		return manager
	})
}

func (s *BaseServer) ReverseProxyDomainManager() *manager.Manager {
	return Create(s, func() *manager.Manager {
		m := manager.NewManager(s.Store(), s.ProxyManager(), s.PermissionsManager(), s.AccountManager())
		return &m
	})
}
