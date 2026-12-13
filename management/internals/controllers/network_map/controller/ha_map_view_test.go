// ha_map_view_test.go | management/internals/controllers/network_map/controller | rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	gproto "google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func TestManagementHAUnchangedPeerView(t *testing.T) {
	first := &proto.SyncResponse{
		NetbirdConfig: &proto.NetbirdConfig{AuthToken: []byte("transient")},
		NetworkMap: &proto.NetworkMap{
			Serial: 30,
			RemotePeers: []*proto.RemotePeerConfig{
				{WgPubKey: "first", AllowedIps: []string{"100.64.0.1/32"}},
				{WgPubKey: "second", AllowedIps: []string{"100.64.0.2/32"}},
			},
			SshAuth: &proto.SSHAuth{
				AuthorizedUsers: [][]byte{[]byte("Alice"), []byte("Bob")},
				MachineUsers: map[string]*proto.MachineUserIndexes{
					"svc": {Indexes: []uint32{0}},
				},
			},
		},
		Checks: []*proto.Checks{{CertificateChallenge: &proto.CertificateChallenge{Nonce: []byte("rpc")}}},
	}
	same := gproto.CloneOf(first)
	same.NetworkMap.Serial++
	same.NetworkMap.RemotePeers[0], same.NetworkMap.RemotePeers[1] = same.NetworkMap.RemotePeers[1], same.NetworkMap.RemotePeers[0]
	same.NetworkMap.SshAuth.AuthorizedUsers = [][]byte{[]byte("Bob"), []byte("Alice")}
	same.NetworkMap.SshAuth.MachineUsers["svc"].Indexes = []uint32{1}
	same.NetbirdConfig = nil
	same.Checks[0].CertificateChallenge.Nonce = []byte("another RPC")

	require.Equal(t, networkViewHash(first), networkViewHash(same))
	require.EqualValues(t, 30, first.GetNetworkMap().GetSerial())
	require.Equal(t, "first", first.GetNetworkMap().GetRemotePeers()[0].GetWgPubKey())
	require.Equal(t, []uint32{1}, same.NetworkMap.SshAuth.MachineUsers["svc"].Indexes)

	same.NetworkMap.SshAuth.MachineUsers["svc"].Indexes = []uint32{0}
	require.NotEqual(t, networkViewHash(first), networkViewHash(same), "changing the actual authorized identity changes the view")
}

func TestManagementHAIndexedComponentsView(t *testing.T) {
	initial := &proto.SyncResponse{
		NetworkMapEnvelope: &proto.NetworkMapEnvelope{
			Payload: &proto.NetworkMapEnvelope_Full{Full: &proto.NetworkMapComponentsFull{
				Serial:  40,
				Network: &proto.AccountNetwork{Serial: 40},
				Peers:   []*proto.PeerCompact{{WgPubKey: []byte("source")}, {WgPubKey: []byte("target")}},
				Groups: []*proto.GroupCompact{{Id: "included", PeerIndexes: []uint32{0},
					Resources: []*proto.ResourceCompact{{Type: "peer", PeerIndexSet: true, PeerIndex: 1}}}},
				Policies: []*proto.PolicyCompact{{Id: "policy", DestinationResource: &proto.ResourceCompact{Type: "peer", PeerIndexSet: true, PeerIndex: 1}}},
			}},
		},
	}
	reordered := gproto.CloneOf(initial)
	full := reordered.GetNetworkMapEnvelope().GetFull()
	full.Serial++
	full.Network.Serial++
	full.Peers[0], full.Peers[1] = full.Peers[1], full.Peers[0]
	full.Groups[0].PeerIndexes[0] = 1
	full.Groups[0].Resources[0].PeerIndex = 0
	full.Policies[0].DestinationResource.PeerIndex = 0
	require.Equal(t, networkViewHash(initial), networkViewHash(reordered))

	full.Policies[0].DestinationResource.PeerIndex = 1
	require.NotEqual(t, networkViewHash(initial), networkViewHash(reordered))
}

type haTestSender func(context.Context, string, chan *network_map.UpdateMessage, *network_map.UpdateMessage) bool

func (f haTestSender) SendSessionUpdate(ctx context.Context, peerID string, stream chan *network_map.UpdateMessage, update *network_map.UpdateMessage) bool {
	return f(ctx, peerID, stream, update)
}

func TestManagementHAReconciliationAndBackpressure(t *testing.T) {
	channel := make(chan *network_map.UpdateMessage, 1)
	otherAccount := make(chan *network_map.UpdateMessage, 1)
	updates := 0
	accept := false
	h := &haMapProjection{
		sessions: map[string]*haMapSession{
			"id":    {accountID: "account-A", channel: channel},
			"other": {accountID: "account-B", channel: otherAccount},
		},
		sender: haTestSender(func(_ context.Context, id string, recipient chan *network_map.UpdateMessage, msg *network_map.UpdateMessage) bool {
			require.Equal(t, "id", id)
			require.Equal(t, (chan *network_map.UpdateMessage)(channel), recipient)
			updates++
			return accept
		}),
	}
	sessions := h.selections("account-A", []string{"id", "other"})
	require.Len(t, sessions, 1)
	response := &proto.SyncResponse{NetworkMap: &proto.NetworkMap{Serial: 15}}
	h.sessions["id"].view = networkViewHash(response)
	h.deliver(context.Background(), "id", sessions["id"], response, 0)
	require.Zero(t, updates, "no resend for an otherwise unchanged peer map during reconciliation")
	h.deliver(context.Background(), "id", sessions["id"], response, 12)
	require.Equal(t, 1, updates, "a substantive explicit invalidation retries on a saturated channel")
	require.True(t, h.sessions["id"].pending)
	accept = true
	h.deliver(context.Background(), "id", sessions["id"], response, 0)
	require.Equal(t, 2, updates, "durable reconciliation retries the dropped delivery")
	require.False(t, h.sessions["id"].pending)
	h.deliver(context.Background(), "id", sessions["id"], response, 12)
	require.Equal(t, 2, updates, "an already-enqueued event is deduplicated")
	h.sessions["id"].channel = make(chan *network_map.UpdateMessage)
	h.deliver(context.Background(), "id", sessions["id"], response, 13)
	require.Equal(t, 2, updates, "an old session selection cannot enqueue on a replacement")
}
