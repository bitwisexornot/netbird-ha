// endpoint_test.go|management/internals/shared/grpc/endpoint_test.go|rev 2.1.0
package grpc

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	sharedgrpc "github.com/bitwisexornot/netbranch/shared/management/grpc"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	pb "google.golang.org/protobuf/proto"
)

func TestEndpointCommitmentAcrossMapSources(t *testing.T) {
	c := newTestComponents()
	for i, id := range []string{"peer-a", "peer-b", "peer-c"} {
		c.Peers[id].Key = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 32))
	}
	local := c.Peers["peer-a"].Key
	pc := &rpc.PeerConfig{Fqdn: "peera.example.test"}
	env := EncodeNetworkMapEnvelope(ComponentsEnvelopeInput{Components: c, PeerConfig: pc, DNSDomain: "example.test"})
	m := &rpc.SyncResponse{PeerConfig: pc, NetworkMapEnvelope: env, Version: int32(sharedgrpc.ComponentNetworkMap)}
	if err := materializeEndpoint(t.Context(), local, m, 7); err != nil || m.NetworkMapEnvelope != nil || m.Version != int32(sharedgrpc.Base) {
		t.Fatal("component preparation", err)
	}
	hosts, digest, err := endpoint.Snapshot(m.NetworkMap, local)
	if err != nil || len(hosts) != 2 {
		t.Fatalf("expanded snapshot: %v, %d hosts", err, len(hosts))
	}
	encoded, err := pb.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	got := new(rpc.SyncResponse)
	if err := pb.Unmarshal(encoded, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(endpoint.Digest(got.NetworkMap), digest) {
		t.Fatal("wire snapshot changed")
	}
	reversed := got.NetworkMap.RemotePeers
	reversed[0], reversed[1] = reversed[1], reversed[0]
	if err := materializeEndpoint(t.Context(), local, got, 7); err != nil || !bytes.Equal(endpoint.Digest(got.NetworkMap), digest) {
		t.Fatal("unstable direct map")
	}
	if got.NetworkMap.RemotePeers[0] == reversed[0] || reversed[0].WgPubKey != hosts[1].Key {
		t.Fatal("shared snapshot modified")
	}
	for _, bad := range []*rpc.SyncResponse{
		{NetworkMap: got.NetworkMap, Version: 99},
		{NetworkMap: got.NetworkMap, NetworkMapEnvelope: env},
		{NetworkMap: got.NetworkMap, NetworkMapEnvelope: env, Version: int32(sharedgrpc.ComponentNetworkMap)},
		{NetworkMapEnvelope: env},
		{NetworkMap: &rpc.NetworkMap{Serial: 8}},
	} {
		if materializeEndpoint(t.Context(), local, bad, 7) == nil {
			t.Fatal("accepted ambiguous shape or changed serial")
		}
	}
}
