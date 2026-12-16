// server_test.go|management/internals/server/server_test.go|rev 4.0.0

package server

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/mock/gomock"

	"github.com/bitwisexornot/netbranch/management/internals/controllers/peerliveness"
	"github.com/bitwisexornot/netbranch/management/internals/modules/peers"
	"github.com/bitwisexornot/netbranch/management/internals/modules/peers/ephemeral"
	nbconfig "github.com/bitwisexornot/netbranch/management/internals/server/config"
	"github.com/bitwisexornot/netbranch/management/server/integrations/integrated_validator"
	nbpeer "github.com/bitwisexornot/netbranch/management/server/peer"
	"github.com/bitwisexornot/netbranch/management/server/settings"
	"github.com/bitwisexornot/netbranch/management/server/telemetry"
	"github.com/bitwisexornot/netbranch/management/server/types"
)

type noopEphemeralManager struct{}

func (noopEphemeralManager) LoadInitialPeers(context.Context)                 {}
func (noopEphemeralManager) Stop()                                            {}
func (noopEphemeralManager) OnPeerConnected(context.Context, *nbpeer.Peer)    {}
func (noopEphemeralManager) OnPeerDisconnected(context.Context, *nbpeer.Peer) {}

func newStartTestServer(t *testing.T, liveness peerliveness.Controller) *BaseServer {
	t.Helper()

	srv := NewServer(&Config{NbConfig: &nbconfig.Config{
		HttpConfig: &nbconfig.HttpServerConfig{CertFile: "missing.pem", CertKey: "missing.key"},
	}})
	Inject[peers.Manager](srv, peers.NewMockManager(gomock.NewController(t)))
	Inject[telemetry.AppMetrics](srv, &telemetry.MockAppMetrics{ExposeFunc: func(context.Context, int, string) error { return nil }})
	Inject[ephemeral.Manager](srv, noopEphemeralManager{})
	Inject[peerliveness.Controller](srv, liveness)
	return srv
}

func TestStart_ReleasesPeerLivenessWhenBootFailsAfterItStarted(t *testing.T) {
	liveness := peerliveness.NewMockController(gomock.NewController(t))
	liveness.EXPECT().Start(gomock.Any()).Return(nil)
	liveness.EXPECT().Release(gomock.Any()).Return(nil)

	require.ErrorContains(t, newStartTestServer(t, liveness).startServing(t.Context(), t.Context(), "127.0.0.1:443"), "missing.pem")
}

func TestStart_DoesNotReleasePeerLivenessWhenItFailsToStart(t *testing.T) {
	liveness := peerliveness.NewMockController(gomock.NewController(t))
	liveness.EXPECT().Start(gomock.Any()).Return(errors.New("boom"))

	require.Error(t, newStartTestServer(t, liveness).startServing(t.Context(), t.Context(), "127.0.0.1:443"))
}

func TestNetworkMapStore_UsesEngineResolvedByConnection(t *testing.T) {
	t.Setenv("NETBRANCH_STORE_ENGINE", string(types.SqliteStoreEngine))

	srv := NewServer(&Config{NbConfig: &nbconfig.Config{Datadir: t.TempDir()}})
	ctrl := gomock.NewController(t)
	Inject[integrated_validator.IntegratedValidator](srv, integrated_validator.NewMockIntegratedValidator(ctrl))
	Inject[settings.Manager](srv, settings.NewMockManager(ctrl))
	Inject[telemetry.AppMetrics](srv, &telemetry.MockAppMetrics{GetMeterFunc: func() metric.Meter { return noop.NewMeterProvider().Meter("test") }})
	t.Cleanup(func() { require.NoError(t, srv.DBConn().Close()) })

	require.Empty(t, srv.Config.StoreConfig.Engine, "the engine must come from the environment, not the config")
	require.NotNil(t, srv.NetworkMapStore(), "an unset configured engine must not disable the network map store")
}

func TestDeploymentBeforeLiveness(t *testing.T) {
	srv := newStartTestServer(t, peerliveness.NewMockController(gomock.NewController(t)))
	srv.listenAddress = "127.0.0.1:443"
	srv.Config.ManagementHAConfigFile = "/unavailable"
	require.ErrorContains(t, srv.Start(t.Context()), "generation-two deployment file")
}

func TestFullEndpointSnapshots(t *testing.T) {
	v := 1
	cfg := &nbconfig.Config{HighestSupportedSyncMessageVersion: &v, PerAccountHighestSupportedSyncMessageVersion: map[string]int{"approved": 1}}
	s := &BaseServer{Config: cfg}
	s.fullEndpointSnapshots()
	require.NotNil(t, s.Config.HighestSupportedSyncMessageVersion)
	require.Zero(t, *s.Config.HighestSupportedSyncMessageVersion)
	require.Empty(t, s.Config.PerAccountHighestSupportedSyncMessageVersion)
	require.Equal(t, 1, *cfg.HighestSupportedSyncMessageVersion)
	require.Equal(t, 1, cfg.PerAccountHighestSupportedSyncMessageVersion["approved"])
}
