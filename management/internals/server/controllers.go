// controllers.go|management/internals/server/controllers.go|rev 4.0.0

package server

import (
	"context"
	"fmt"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/proxy"
	proxymanager "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/proxy/manager"

	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map"
	nmapcontroller "github.com/bitwisexornot/netbranch/management/internals/controllers/network_map/controller"
	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map/update_channel"
	"github.com/bitwisexornot/netbranch/management/internals/controllers/peerliveness"
	peerlivenesscontroller "github.com/bitwisexornot/netbranch/management/internals/controllers/peerliveness/controller"
	"github.com/bitwisexornot/netbranch/management/internals/modules/peers/ephemeral"
	"github.com/bitwisexornot/netbranch/management/internals/modules/peers/ephemeral/manager"
	"github.com/bitwisexornot/netbranch/management/internals/shared/grpc"
	"github.com/bitwisexornot/netbranch/management/server"
	"github.com/bitwisexornot/netbranch/management/server/activity"
	"github.com/bitwisexornot/netbranch/management/server/auth"
	"github.com/bitwisexornot/netbranch/management/server/integrations/integrated_validator"
	"github.com/bitwisexornot/netbranch/management/server/integrations/integrated_validator/validator"
	"github.com/bitwisexornot/netbranch/management/server/job"
	"github.com/bitwisexornot/netbranch/management/server/types"
	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	sharedgrpc "github.com/bitwisexornot/netbranch/shared/management/grpc"
)

func (s *BaseServer) PeersUpdateManager() network_map.PeersUpdateManager {
	return Create(s, func() network_map.PeersUpdateManager {
		return update_channel.NewPeersUpdateManager(s.Metrics())
	})
}

func (s *BaseServer) PeerLiveness() peerliveness.Controller {
	return Create(s, func() peerliveness.Controller {
		return peerlivenesscontroller.NewController(s.Store())
	})
}

func (s *BaseServer) JobManager() *job.Manager {
	return Create(s, func() *job.Manager {
		return job.NewJobManager(s.Metrics(), s.Store(), s.PeersManager())
	})
}

func (s *BaseServer) IntegratedValidator() integrated_validator.IntegratedValidator {
	return Create(s, func() integrated_validator.IntegratedValidator {
		integratedPeerValidator, err := validator.NewIntegratedValidator(
			context.Background(),
			s.PeersManager(),
			s.SettingsManager(),
			s.EventStore(),
			s.CacheStore())
		if err != nil {
			log.Errorf("failed to create integrated peer validator: %v", err)
		}
		return integratedPeerValidator
	})
}

func (s *BaseServer) SecretsManager() grpc.SecretsManager {
	return Create(s, func() grpc.SecretsManager {
		opts := []grpc.SecretsManagerOption{grpc.WithPeerAuth(s.Config.PeerAuth)}
		if s.managementHA != nil {
			opts = append(opts, grpc.WithManagementTransportKey(s.managementHA.transportKey))
		}
		secretsManager, err := grpc.NewTimeBasedAuthSecretsManager(s.PeersUpdateManager(), s.Config.TURNConfig, s.Config.Relay, s.SettingsManager(), s.GroupsManager(), opts...)
		if err != nil {
			log.Fatalf("failed to create secrets manager: %v", err)
		}
		return secretsManager
	})
}

func (s *BaseServer) SessionStore() *auth.SessionStore {
	return Create(s, func() *auth.SessionStore {
		return auth.NewSessionStore(s.CacheStore())
	})
}

func (s *BaseServer) initializeIdentity(ctx context.Context) error {
	manager, err := auth.NewManager(ctx, s.Store(), s.Config.Identity, s.Config.DeploymentFile)
	if err != nil {
		return fmt.Errorf("initialize identity: %w", err)
	}
	peers, ok := manager.(auth.PeerManager)
	if !ok || peers.Authority() == nil {
		return fmt.Errorf("missing peer authority")
	}
	if peers.Authority().EndpointPolicy() == endpoint.Version {
		s.fullEndpointSnapshots()
	}
	Inject[auth.Manager](s, manager)
	return nil
}

// Endpoint frames always carry a complete map. Select that representation
// before either the initial or the update controller starts. This reuses
// SyncAndMarkPeer's validated calculation, avoids a second database snapshot
// and ensures per-account preferences cannot select a different encoding.
func (s *BaseServer) fullEndpointSnapshots() {
	cfg := *s.Config
	version := int(sharedgrpc.Base)
	cfg.HighestSupportedSyncMessageVersion = &version
	cfg.PerAccountHighestSupportedSyncMessageVersion = nil
	s.Config = &cfg
}

func (s *BaseServer) AuthManager() auth.Manager {
	return Create(s, func() auth.Manager { panic("identity has not passed startup checks") })
}

func (s *BaseServer) EphemeralManager() ephemeral.Manager {
	return Create(s, func() ephemeral.Manager {
		em := manager.NewEphemeralManager(s.Store(), s.PeersManager())
		if metrics := s.Metrics(); metrics != nil {
			em.SetMetrics(metrics.EphemeralPeersMetrics())
		}
		return em
	})
}

func (s *BaseServer) NetworkMapController() network_map.Controller {
	return Create(s, func() network_map.Controller {
		return nmapcontroller.NewController(context.Background(), s.Store(), s.Metrics(), s.PeersUpdateManager(), s.AccountRequestBuffer(), s.IntegratedValidator(), s.SettingsManager(), s.DNSDomain(), s.EphemeralManager(), s.Config, s.NetworkMapStore())
	})
}

func (s *BaseServer) ServiceProxyController() proxy.Controller {
	return Create(s, func() proxy.Controller {
		controller, err := proxymanager.NewGRPCController(s.ReverseProxyGRPCServer(), s.Metrics().GetMeter())
		if err != nil {
			log.Fatalf("failed to create service proxy controller: %v", err)
		}
		return controller
	})
}

func (s *BaseServer) AccountRequestBuffer() *server.AccountRequestBuffer {
	return Create(s, func() *server.AccountRequestBuffer {
		return server.NewAccountRequestBuffer(context.Background(), s.Store())
	})
}

func (s *BaseServer) DNSDomain() string {
	return s.dnsDomain
}

// Reconcile withdrawals even when the peer disconnects before its lease expires.
// Only acknowledge the revision queued for publication, never a newer change.
func (s *BaseServer) sweepLeases(ctx context.Context) {
	m := s.AuthManager().(auth.PeerManager)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			query, cancel := context.WithTimeout(ctx, 10*time.Second)
			expired, e := m.Authority().HostChanges(query)
			if e != nil {
				log.WithContext(ctx).Warn("host capability reconciliation unavailable")
			} else {
				for peer, account := range expired {
					if err := s.AccountManager().DeletePeer(query, account, peer, activity.SystemInitiator); err != nil {
						log.WithContext(ctx).Warn("temporary peer removal pending")
					}
				}
			}
			pending, err := m.Authority().Sweep(query)
			if err != nil {
				log.WithContext(ctx).Warn("lease reconciliation unavailable")
			}
			for account, revision := range pending {
				reason := types.UpdateReason{Resource: types.UpdateResourcePeer, Operation: types.UpdateOperationRefresh}
				if err := s.NetworkMapController().UpdateAccountPeers(query, account, reason); err != nil {
					continue
				}
				if err := m.Authority().Acknowledge(query, account, revision); err != nil {
					log.WithContext(ctx).Warn("lease publication pending")
				}
			}
			cancel()
		}
	}
}
