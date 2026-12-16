package cmd

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc"

	"github.com/bitwisexornot/netbranch/management/server/integrations/integrated_validator/validator"

	nbcache "github.com/bitwisexornot/netbranch/management/server/cache"

	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map/controller"
	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map/update_channel"
	"github.com/bitwisexornot/netbranch/management/internals/controllers/peerliveness/peerlivenesstest"
	"github.com/bitwisexornot/netbranch/management/internals/modules/peers"
	"github.com/bitwisexornot/netbranch/management/internals/modules/peers/ephemeral/manager"
	networkmapdb "github.com/bitwisexornot/netbranch/management/internals/network_map_db"
	networkmapdbfactory "github.com/bitwisexornot/netbranch/management/internals/network_map_db/factory"
	nbgrpc "github.com/bitwisexornot/netbranch/management/internals/shared/grpc"
	"github.com/bitwisexornot/netbranch/management/server/job"

	clientProto "github.com/bitwisexornot/netbranch/client/proto"
	client "github.com/bitwisexornot/netbranch/client/server"
	"github.com/bitwisexornot/netbranch/management/internals/server/config"
	mgmt "github.com/bitwisexornot/netbranch/management/server"
	"github.com/bitwisexornot/netbranch/management/server/activity"
	"github.com/bitwisexornot/netbranch/management/server/groups"
	"github.com/bitwisexornot/netbranch/management/server/permissions"
	"github.com/bitwisexornot/netbranch/management/server/settings"
	nbstore "github.com/bitwisexornot/netbranch/management/server/store"
	"github.com/bitwisexornot/netbranch/management/server/telemetry"
	"github.com/bitwisexornot/netbranch/management/server/types"
	mgmtProto "github.com/bitwisexornot/netbranch/shared/management/proto"
	sigProto "github.com/bitwisexornot/netbranch/shared/signal/proto"
	sig "github.com/bitwisexornot/netbranch/signal/server"
	"github.com/bitwisexornot/netbranch/util"
)

func startTestingServices(t *testing.T) string {
	t.Helper()
	config := &config.Config{}
	_, err := util.ReadJson("../testdata/management.json", config)
	if err != nil {
		t.Fatal(err)
	}

	_, signalLis := startSignal(t)
	signalAddr := signalLis.Addr().String()
	config.Signal.URI = signalAddr

	_, mgmLis := startManagement(t, config, "../testdata/store.sql")
	mgmAddr := mgmLis.Addr().String()
	return mgmAddr
}

func startSignal(t *testing.T) (*grpc.Server, net.Listener) {
	t.Helper()
	lis, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	srv, err := sig.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)

	sigProto.RegisterSignalExchangeServer(s, srv)
	go func() {
		if err := s.Serve(lis); err != nil {
			panic(err)
		}
	}()

	return s, lis
}

func startManagement(t *testing.T, config *config.Config, testFile string) (*grpc.Server, net.Listener) {
	t.Helper()

	lis, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	dbDir := t.TempDir()
	store, cleanUp, err := nbstore.NewTestStoreFromSQL(context.Background(), testFile, dbDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanUp)

	eventStore := &activity.InMemoryEventStore{}

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	permissionsManagerMock := permissions.NewMockManager(ctrl)
	peerLiveness := peerlivenesstest.NewStarted(t, store)
	peersmanager := peers.NewManager(store, permissionsManagerMock, peerLiveness)
	settingsManagerMock := settings.NewMockManager(ctrl)

	jobManager := job.NewJobManager(nil, store, peersmanager)

	ctx := context.Background()

	cacheStore, err := nbcache.NewStore(ctx, 100*time.Millisecond, 300*time.Millisecond, 100)
	if err != nil {
		t.Fatal(err)
	}

	iv, _ := validator.NewIntegratedValidator(ctx, peersmanager, settingsManagerMock, eventStore, cacheStore)

	metrics, err := telemetry.NewDefaultAppMetrics(ctx)
	require.NoError(t, err)

	settingsMockManager := settings.NewMockManager(ctrl)
	groupsManager := groups.NewManagerMock()

	settingsMockManager.EXPECT().
		GetSettings(gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&types.Settings{}, nil).
		AnyTimes()

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := mgmt.NewAccountRequestBuffer(ctx, store)

	nmapStoreConfig, err := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(nbstore.GetStoreEngineFromEnv()).
		WithSqliteDataDir(dbDir).
		WithPostgresDSNFromSQLStore(store).
		Finish()
	require.NoError(t, err)

	nmapDbStore, err := networkmapdbfactory.NewNetworkMapDBStore(
		context.Background(),
		nmapStoreConfig,
		iv,
		settingsMockManager,
		nil,
		metrics.GetMeter(),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nmapDbStore.Store.Close() })

	networkMapController := controller.NewController(ctx, store, metrics, updateManager, requestBuffer, mgmt.MockIntegratedValidator{}, settingsMockManager, "netbranch.cloud", manager.NewEphemeralManager(store, peersmanager), config, nmapDbStore)

	accountManager, err := mgmt.BuildManager(ctx, config, store, networkMapController, jobManager, nil, "", eventStore, nil, false, iv, metrics, settingsMockManager, permissionsManagerMock, false, cacheStore, peerLiveness)
	if err != nil {
		t.Fatal(err)
	}

	secretsManager, err := nbgrpc.NewTimeBasedAuthSecretsManager(updateManager, config.TURNConfig, config.Relay, settingsMockManager, groupsManager)
	if err != nil {
		t.Fatal(err)
	}
	mgmtServer, err := nbgrpc.NewServer(config, accountManager, settingsMockManager, jobManager, secretsManager, nil, nil, &mgmt.MockIntegratedValidator{}, networkMapController, nil)
	if err != nil {
		t.Fatal(err)
	}
	mgmtProto.RegisterManagementServiceServer(s, mgmtServer)
	go func() {
		if err := s.Serve(lis); err != nil {
			t.Error(err)
		}
	}()

	return s, lis
}

func startClientDaemon(
	t *testing.T, ctx context.Context, _, _ string,
) (*grpc.Server, net.Listener) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()

	server := client.New(ctx,
		"", "", false, false, false, false)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	clientProto.RegisterDaemonServiceServer(s, server)
	go func() {
		if err := s.Serve(lis); err != nil {
			t.Error(err)
		}
	}()

	time.Sleep(time.Second)

	return s, lis
}
