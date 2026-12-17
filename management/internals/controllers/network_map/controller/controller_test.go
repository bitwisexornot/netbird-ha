package controller

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map"
	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map/update_channel"
	networkmapdb "github.com/bitwisexornot/netbranch/management/internals/network_map_db"
	"github.com/bitwisexornot/netbranch/management/internals/shared/requestbuffer"
	nbpeer "github.com/bitwisexornot/netbranch/management/server/peer"
	"github.com/bitwisexornot/netbranch/management/server/telemetry"
	"github.com/bitwisexornot/netbranch/management/server/types"
	"github.com/bitwisexornot/netbranch/shared/management/networkmap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestComputeForwarderPort(t *testing.T) {
	// Test with empty peers list
	peers := []*nbpeer.Peer{}
	result := computeForwarderPort(peers, "v0.59.0")
	if result != int64(network_map.OldForwarderPort) {
		t.Errorf("Expected %d for empty peers list, got %d", network_map.OldForwarderPort, result)
	}

	// Test with peers that have old versions
	peers = []*nbpeer.Peer{
		{
			Meta: nbpeer.PeerSystemMeta{
				WtVersion: "0.57.0",
			},
		},
		{
			Meta: nbpeer.PeerSystemMeta{
				WtVersion: "0.26.0",
			},
		},
	}
	result = computeForwarderPort(peers, "v0.59.0")
	if result != int64(network_map.OldForwarderPort) {
		t.Errorf("Expected %d for peers with old versions, got %d", network_map.OldForwarderPort, result)
	}

	// Test with peers that have new versions
	peers = []*nbpeer.Peer{
		{
			Meta: nbpeer.PeerSystemMeta{
				WtVersion: "0.59.0",
			},
		},
		{
			Meta: nbpeer.PeerSystemMeta{
				WtVersion: "0.59.0",
			},
		},
	}
	result = computeForwarderPort(peers, "v0.59.0")
	if result != int64(network_map.DnsForwarderPort) {
		t.Errorf("Expected %d for peers with new versions, got %d", network_map.DnsForwarderPort, result)
	}

	// Test with peers that have mixed versions
	peers = []*nbpeer.Peer{
		{
			Meta: nbpeer.PeerSystemMeta{
				WtVersion: "0.59.0",
			},
		},
		{
			Meta: nbpeer.PeerSystemMeta{
				WtVersion: "0.57.0",
			},
		},
	}
	result = computeForwarderPort(peers, "v0.59.0")
	if result != int64(network_map.OldForwarderPort) {
		t.Errorf("Expected %d for peers with mixed versions, got %d", network_map.OldForwarderPort, result)
	}

	// Test with peers that have empty version
	peers = []*nbpeer.Peer{
		{
			Meta: nbpeer.PeerSystemMeta{
				WtVersion: "",
			},
		},
	}
	result = computeForwarderPort(peers, "v0.59.0")
	if result != int64(network_map.OldForwarderPort) {
		t.Errorf("Expected %d for peers with empty version, got %d", network_map.OldForwarderPort, result)
	}

	peers = []*nbpeer.Peer{
		{
			Meta: nbpeer.PeerSystemMeta{
				WtVersion: "development",
			},
		},
	}
	result = computeForwarderPort(peers, "v0.59.0")
	if result == int64(network_map.OldForwarderPort) {
		t.Errorf("Expected %d for peers with dev version, got %d", network_map.DnsForwarderPort, result)
	}

	// Test with peers that have unknown version string
	peers = []*nbpeer.Peer{
		{
			Meta: nbpeer.PeerSystemMeta{
				WtVersion: "unknown",
			},
		},
	}
	result = computeForwarderPort(peers, "v0.59.0")
	if result != int64(network_map.OldForwarderPort) {
		t.Errorf("Expected %d for peers with unknown version, got %d", network_map.OldForwarderPort, result)
	}
}

func TestGetValidatedPeerWithComponents_DeletedPeer(t *testing.T) {
	c := Controller{
		nmdataBuffer: requestbuffer.NewSerialized(context.Background(), "network map data request buffer", 100*time.Millisecond,
			func(ctx context.Context, key string) (*networkmap.NetworkMapData, error) {
				return &networkmap.NetworkMapData{}, nil
			}),
	}

	_, components, _, _, err := c.GetValidatedPeerWithComponents(context.TODO(), false, "test-account-id", &nbpeer.Peer{ID: "test-peer-id"})

	assert.NotNil(t, components)
	assert.True(t, components.IsEmpty())
	assert.Nil(t, err)
}

func TestUpdateAffectedPeers_CountsReason(t *testing.T) {
	ctx := context.Background()
	reader := sdkmetric.NewManualReader()
	metrics, err := telemetry.NewAccountManagerMetrics(ctx, sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test"))
	require.NoError(t, err)

	c := Controller{accountManagerMetrics: metrics, peersUpdateManager: update_channel.NewPeersUpdateManager(nil)}
	reason := types.UpdateReason{Resource: types.UpdateResourceZoneRecord, Operation: types.UpdateOperationCreate}

	require.NoError(t, c.UpdateAffectedPeers(ctx, "account-1", []string{"peer-1"}, reason))
	require.NoError(t, c.UpdateAffectedPeers(ctx, "account-1", nil, reason))

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(ctx, &rm))

	counts := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "management.account.update.account.peers.counter" {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				resource, _ := dp.Attributes.Value("resource")
				operation, _ := dp.Attributes.Value("operation")
				counts[resource.AsString()+"/"+operation.AsString()] += dp.Value
			}
		}
	}
	assert.Equal(t, map[string]int64{"zone_record/create": 1}, counts)
}

// A stalled snapshot must not indefinitely occupy the serialized per-account
// buffer after all request-scoped callers have timed out.
type stalledSnapshotStore struct{}

func (stalledSnapshotStore) BeginTx(ctx context.Context) (networkmapdb.NetworkMapDBStoreConn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (stalledSnapshotStore) Exec(context.Context, string, ...any) error { return nil }
func (stalledSnapshotStore) Close() error                               { return nil }

func TestFetchNetworkMapData_ExistingMapBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := Controller{nmdataStore: &networkmapdb.NetworkMapDBStoreImpl{Store: stalledSnapshotStore{}}}
		start := time.Now()
		data, err := c.fetchNetworkMapData(t.Context(), "account")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Nil(t, data)
		require.Equal(t, mapOperationTimeout, time.Since(start))
	})
}
