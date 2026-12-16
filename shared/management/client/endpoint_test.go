// endpoint_test.go|shared/management/client/endpoint_test.go|rev 2.1.0
package client

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/encryption"
	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	pb "google.golang.org/protobuf/proto"
)

type receiptTransport struct {
	rpc.ManagementServiceClient
	server, peer wgtypes.Key
	got          []*rpc.SyncMetaRequest
}

func (m *receiptTransport) SyncMeta(ctx context.Context, in *rpc.EncryptedMessage, _ ...grpc.CallOption) (*rpc.Empty, error) {
	req := new(rpc.SyncMetaRequest)
	if _, ok := ctx.Deadline(); !ok || in.WgPubKey != m.peer.String() || encryption.DecryptMessage(m.peer, m.server, in.Body, req) != nil {
		return nil, endpoint.ErrPolicy
	}
	m.got = append(m.got, req)
	return &rpc.Empty{}, nil
}

type receiptStream struct {
	rpc.ManagementService_SyncClient
	msgs []*rpc.EncryptedMessage
	ctx  context.Context
}

func (s *receiptStream) Context() context.Context { return s.ctx }
func (s *receiptStream) Recv() (*rpc.EncryptedMessage, error) {
	if len(s.msgs) == 0 {
		return nil, io.EOF
	}
	msg := s.msgs[0]
	s.msgs = s.msgs[1:]
	return msg, nil
}

func TestEncryptedInstallationReceipts(t *testing.T) {
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	server, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	transport := &receiptTransport{peer: peer.PublicKey(), server: server}
	c := &GrpcClient{key: peer, realClient: transport}
	hello := &rpc.EndpointHello{Version: 1, Connection: bytes.Repeat([]byte{1}, 32), Boot: bytes.Repeat([]byte{2}, 32)}
	f := &rpc.EndpointFrame{Hello: hello, Recipient: peer.PublicKey().String(), Sequence: 1, Serial: 4, Epoch: 1, Cursor: 3, Deadline: time.Now().Unix() + 14, MapDigest: bytes.Repeat([]byte{3}, 32), Challenge: bytes.Repeat([]byte{4}, 32)}
	body, err := encryption.EncryptMessage(peer.PublicKey(), server, &rpc.SyncResponse{Endpoint: f})
	if err != nil {
		t.Fatal(err)
	}
	msg := &rpc.EncryptedMessage{Body: body, WgPubKey: server.PublicKey().String()}
	recv := func(h *rpc.EndpointHello, apply func(*rpc.SyncResponse) error, messages ...*rpc.EncryptedMessage) error {
		return c.receiveUpdatesEvents(&receiptStream{msgs: messages, ctx: t.Context()}, server.PublicKey(), apply, h)
	}
	refuse := func(_ *rpc.SyncResponse) error { return endpoint.ErrPolicy }
	if recv(hello, refuse, msg) != endpoint.ErrPolicy || len(transport.got) != 0 {
		t.Fatal("acknowledged failed installation")
	}
	applies := 0
	apply := func(m *rpc.SyncResponse) error {
		if !pb.Equal(m.Endpoint, f) {
			t.Fatal("handler received changed frame")
		}
		applies++
		return nil
	}
	other := pb.Clone(hello).(*rpc.EndpointHello)
	other.Connection[0]++
	if err := recv(other, apply, msg); err == nil || err == io.EOF || applies != 0 || len(transport.got) != 0 {
		t.Fatal("changed connection applied")
	}
	if err := recv(hello, apply, msg, msg); err == nil || err == io.EOF || applies != 1 || len(transport.got) != 1 {
		t.Fatal("replay applied")
	}
	expected := &rpc.SyncMetaRequest{Applied: &rpc.EndpointReceipt{Challenge: f.Challenge, FrameDigest: endpoint.Digest(f), InstalledMap: f.MapDigest}}
	if !pb.Equal(transport.got[0], expected) {
		t.Fatal("acknowledgment not bound to encrypted frame")
	}
	if err := recv(hello, apply, msg); err != io.EOF || applies != 2 || len(transport.got) != 2 {
		t.Fatalf("valid receive: %v", err)
	}
}
