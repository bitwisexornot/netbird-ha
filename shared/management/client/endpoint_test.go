// endpoint_test.go|shared/management/client/endpoint_test.go|rev 4.2.0
package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/client/system"
	"github.com/bitwisexornot/netbranch/encryption"
	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/cenkalti/backoff/v4"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	pb "google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type receiptTransport struct {
	rpc.ManagementServiceClient
	server, peer wgtypes.Key
	got          []*rpc.SyncMetaRequest
	failure      error
	lateSuccess  bool
}

func TestLateEndpointFrameNeverApplied(t *testing.T) {
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	server, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	hello := &rpc.EndpointHello{Version: 1, Connection: bytes.Repeat([]byte{1}, 32), Boot: bytes.Repeat([]byte{2}, 32)}
	nm := &rpc.NetworkMap{Serial: 4, RemotePeersIsEmpty: true, FirewallRulesIsEmpty: true, RoutesFirewallRulesIsEmpty: true}
	now := time.Now()
	f := &rpc.EndpointFrame{Hello: hello, Recipient: peer.PublicKey().String(), Sequence: 1, Serial: 4, Epoch: 1, Cursor: 3,
		Deadline: now.Unix() - 1, MapDigest: endpoint.Digest(nm), Challenge: bytes.Repeat([]byte{4}, 32)}
	base := &rpc.SyncResponse{NetworkMap: nm, Endpoint: f, PolicyExpiresAt: f.Deadline, SessionExpiresAt: timestamppb.New(now.Add(time.Minute))}
	for _, tc := range []struct {
		name   string
		change func(*rpc.SyncResponse)
		retry  bool
	}{
		{"late", func(*rpc.SyncResponse) {}, true},
		{"user expired", func(m *rpc.SyncResponse) { m.SessionExpiresAt = timestamppb.New(now.Add(-time.Second)) }, false},
		{"other session", func(m *rpc.SyncResponse) { m.Endpoint.Hello.Connection[0]++ }, false},
		{"changed digest", func(m *rpc.SyncResponse) { m.Endpoint.MapDigest[0]++ }, false},
		{"wrong sequence", func(m *rpc.SyncResponse) { m.Endpoint.Sequence++ }, false},
		{"missing initial map", func(m *rpc.SyncResponse) { m.NetworkMap = nil }, false},
		{"policy mismatch", func(m *rpc.SyncResponse) { m.PolicyExpiresAt-- }, false},
		{"wrong version", func(m *rpc.SyncResponse) { m.Version++ }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := pb.Clone(base).(*rpc.SyncResponse)
			tc.change(m)
			body, err := encryption.EncryptMessage(peer.PublicKey(), server, m)
			if err != nil {
				t.Fatal(err)
			}
			transport := &receiptTransport{peer: peer.PublicKey(), server: server}
			c := &GrpcClient{key: peer, realClient: transport}
			stops := 0
			ctx := WithInstallationConfirmed(t.Context(), func() { t.Fatal("confirmed") }, func(err error) {
				stops++
				if InstallationRetryable(err) != tc.retry {
					t.Error("incorrect gate interruption")
				}
			})
			stream := &receiptStream{ctx: ctx, msgs: []*rpc.EncryptedMessage{{Body: body}}}
			err = c.receiveUpdatesEvents(stream, server.PublicKey(), func(*rpc.SyncResponse) error {
				t.Fatal("applied late frame")
				return nil
			}, hello)
			if err == nil || (status.Code(err) == codes.DeadlineExceeded) != tc.retry || stops != 1 || len(transport.got) != 0 {
				t.Fatal("wrong late frame disposition")
			}
		})
	}
}

func TestQueuedEndpointFrameNeverApplied(t *testing.T) {
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	server, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	hello := &rpc.EndpointHello{Version: 1, Connection: bytes.Repeat([]byte{1}, 32), Boot: bytes.Repeat([]byte{2}, 32)}
	for _, tc := range []struct {
		name      string
		heartbeat bool
		malformed bool
	}{
		{"map", false, false},
		{"heartbeat", true, false},
		{"map digest mismatch", false, true},
		{"heartbeat grant mismatch", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := &receiptTransport{peer: peer.PublicKey(), server: server}
			c := &GrpcClient{key: peer, realClient: transport}
			confirmed, interrupted, handlers := 0, 0, 0
			ctx := WithInstallationConfirmed(t.Context(), func() { confirmed++ }, func(err error) {
				interrupted++
				if InstallationRetryable(err) == tc.malformed {
					t.Error("wrong suspension classification")
				}
			})
			stream := &receiptStream{ctx: ctx}
			enqueue := func(update *rpc.SyncResponse) {
				body, err := encryption.EncryptMessage(peer.PublicKey(), server, update)
				if err != nil {
					t.Fatal(err)
				}
				stream.msgs = append(stream.msgs, &rpc.EncryptedMessage{Body: body})
			}
			nm := &rpc.NetworkMap{Serial: 4, RemotePeersIsEmpty: true, FirewallRulesIsEmpty: true, RoutesFirewallRulesIsEmpty: true}
			now := time.Now()
			f := &rpc.EndpointFrame{Hello: hello, Recipient: peer.PublicKey().String(), Sequence: 1, Serial: 4, Epoch: 1, Cursor: 3,
				Deadline: now.Unix() + 14, MapDigest: endpoint.Digest(nm), Challenge: bytes.Repeat([]byte{4}, 32)}
			m := &rpc.SyncResponse{NetworkMap: nm, Endpoint: f, PolicyExpiresAt: f.Deadline, SessionExpiresAt: timestamppb.New(now.Add(time.Minute))}
			wantACK := 0
			if tc.heartbeat {
				enqueue(m)
				wantACK = 1
				m.NetworkMap = nil
				f.Sequence++
				f.Challenge[0]++
				if tc.malformed {
					f.Grants = []*rpc.EndpointGrant{{PeerKey: server.PublicKey().String()}}
				}
			} else if tc.malformed {
				f.MapDigest[0]++
			}
			deadline := time.Now().Unix() + 2
			f.Deadline, m.PolicyExpiresAt = deadline, deadline
			enqueue(m)
			err := c.receiveUpdatesEvents(stream, server.PublicKey(), func(update *rpc.SyncResponse) error {
				handlers++
				if tc.heartbeat && handlers == 1 {
					return nil // Only the preceding full map was installed.
				}
				if time.Now().Unix() >= deadline {
					t.Fatal("delivery was already late before entering the handler")
				}
				time.Sleep(time.Until(time.Unix(deadline, 0)))
				return ErrFrameExpiredBeforeApply
			}, hello)
			if err == nil || (status.Code(err) == codes.DeadlineExceeded) == tc.malformed ||
				interrupted != 1 || handlers != wantACK+1 || confirmed != wantACK || len(transport.got) != wantACK {
				t.Fatal("queued frame advanced the stream or returned the wrong disposition")
			}
		})
	}
}

func (m *receiptTransport) SyncMeta(ctx context.Context, in *rpc.EncryptedMessage, _ ...grpc.CallOption) (*rpc.Empty, error) {
	req := new(rpc.SyncMetaRequest)
	if _, ok := ctx.Deadline(); !ok || in.WgPubKey != m.peer.String() || encryption.DecryptMessage(m.peer, m.server, in.Body, req) != nil {
		return nil, endpoint.ErrPolicy
	}
	m.got = append(m.got, req)
	if m.lateSuccess {
		<-ctx.Done() // Simulate transport reporting success after cancellation.
		return &rpc.Empty{}, nil
	}
	if m.failure != nil {
		return nil, m.failure
	}
	return &rpc.Empty{}, nil
}

func TestInstallationReceiptClassifiedAndInterrupted(t *testing.T) {
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	server, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	hello := &rpc.EndpointHello{Version: 1, Connection: bytes.Repeat([]byte{1}, 32), Boot: bytes.Repeat([]byte{2}, 32)}
	f := &rpc.EndpointFrame{Hello: hello, Recipient: peer.PublicKey().String(), Sequence: 1, Serial: 4, Epoch: 1, Cursor: 3, Deadline: time.Now().Unix() + 14, MapDigest: bytes.Repeat([]byte{3}, 32), Challenge: bytes.Repeat([]byte{4}, 32)}
	body, err := encryption.EncryptMessage(peer.PublicKey(), server, &rpc.SyncResponse{Endpoint: f})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("invalid-encrypted-frame", func(t *testing.T) {
		transport := &receiptTransport{peer: peer.PublicKey(), server: server}
		c := &GrpcClient{key: peer, realClient: transport}
		confirmed, interrupted, applied := 0, 0, 0
		ctx := WithInstallationConfirmed(t.Context(), func() { confirmed++ }, func(err error) {
			interrupted++
			if InstallationRetryable(err) || err.Error() != "invalid encrypted endpoint update" {
				t.Error("malformed update classified as transient")
			}
		})
		got := c.receiveUpdatesEvents(&receiptStream{msgs: []*rpc.EncryptedMessage{{Body: []byte("incomplete ciphertext"), WgPubKey: server.PublicKey().String()}}, ctx: ctx}, server.PublicKey(), func(*rpc.SyncResponse) error { applied++; return nil }, hello)
		if got == nil || confirmed != 0 || interrupted != 1 || applied != 0 || len(transport.got) != 0 {
			t.Fatalf("malformed managed update applied: %v", got)
		}
	})
	t.Run("late-success-past-shorter-rpc-deadline", func(t *testing.T) {
		transport := &receiptTransport{peer: peer.PublicKey(), server: server, lateSuccess: true}
		c := &GrpcClient{key: peer, realClient: transport}
		confirmed, interrupted, applied := 0, 0, 0
		ctx := WithInstallationConfirmed(t.Context(), func() { confirmed++ }, func(err error) {
			interrupted++
			if status.Code(err) != codes.DeadlineExceeded || !InstallationRetryable(err) {
				t.Error("late acknowledgment did not remain unconfirmed")
			}
		})
		got := c.receiveUpdatesEvents(&receiptStream{msgs: []*rpc.EncryptedMessage{{Body: body, WgPubKey: server.PublicKey().String()}}, ctx: ctx}, server.PublicKey(), func(*rpc.SyncResponse) error { applied++; return nil }, hello)
		if status.Code(got) != codes.DeadlineExceeded || time.Now().Unix() >= f.Deadline || confirmed != 0 || interrupted != 1 || applied != 1 || len(transport.got) != 1 {
			t.Fatalf("false installation confirmation after RPC cutoff: %v", got)
		}
	})
	for _, tc := range []struct {
		remote, local codes.Code
		retryable     bool
	}{
		{codes.Unavailable, codes.Unavailable, true},
		{codes.DeadlineExceeded, codes.DeadlineExceeded, true},
		{codes.Aborted, codes.Aborted, true},
		{codes.Canceled, codes.Canceled, true},
		{codes.PermissionDenied, codes.PermissionDenied, false},
		{codes.Unauthenticated, codes.PermissionDenied, false},
		{codes.InvalidArgument, codes.Unknown, false},
	} {
		t.Run(tc.remote.String(), func(t *testing.T) {
			transport := &receiptTransport{peer: peer.PublicKey(), server: server, failure: status.Error(tc.remote, "untrusted remote diagnostic")}
			c := &GrpcClient{key: peer, realClient: transport}
			confirmed, interrupted, applied := 0, 0, 0
			ctx := WithInstallationConfirmed(t.Context(), func() { confirmed++ }, func(err error) {
				interrupted++
				if status.Code(err) != tc.local || InstallationRetryable(err) != tc.retryable || strings.Contains(err.Error(), "untrusted remote diagnostic") {
					t.Error("incorrect sanitized installation classification")
				}
			})
			got := c.receiveUpdatesEvents(&receiptStream{msgs: []*rpc.EncryptedMessage{{Body: body, WgPubKey: server.PublicKey().String()}}, ctx: ctx}, server.PublicKey(), func(*rpc.SyncResponse) error { applied++; return nil }, hello)
			if got == nil || status.Code(got) != tc.local || confirmed != 0 || interrupted != 1 || applied != 1 || len(transport.got) != 1 {
				t.Fatalf("false installation confirmation or replay: %v", got)
			}
		})
	}
}

type receiptStream struct {
	rpc.ManagementService_SyncClient
	msgs    []*rpc.EncryptedMessage
	ctx     context.Context
	failure error
}

func (s *receiptStream) Context() context.Context { return s.ctx }
func (s *receiptStream) Recv() (*rpc.EncryptedMessage, error) {
	if len(s.msgs) == 0 {
		if s.failure != nil {
			return nil, s.failure
		}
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

// A terminal authority response must not become a silent reconnect or leave
// a managed packet horizon active. Exercise immediate open and Recv failures.
type syncFailureTransport struct {
	rpc.ManagementServiceClient
	open, receive error
	attempts      int
}

func (m *syncFailureTransport) Sync(ctx context.Context, _ *rpc.EncryptedMessage, _ ...grpc.CallOption) (rpc.ManagementService_SyncClient, error) {
	m.attempts++
	if m.open != nil {
		return nil, m.open
	}
	return &receiptStream{ctx: ctx, failure: m.receive}, nil
}

func TestManagedSyncExplicitTerminalStopsRetry(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("managed direct installation requires Linux boot identity")
	}
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	server, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []codes.Code{codes.Unauthenticated, codes.PermissionDenied, codes.Unavailable} {
		for _, open := range []bool{true, false} {
			name := "receive/" + code.String()
			if open {
				name = "open/" + code.String()
			}
			t.Run(name, func(t *testing.T) {
				remote := status.Error(code, "untrusted remote diagnostic")
				transport := new(syncFailureTransport)
				if open {
					transport.open = remote
				} else {
					transport.receive = remote
				}
				c := &GrpcClient{key: peer, realClient: transport}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				interrupted, confirmed := 0, 0
				ctx = WithInstallationConfirmed(ctx, func() { confirmed++ }, func(err error) {
					interrupted++
					if status.Code(err) != code || InstallationRetryable(err) || strings.Contains(err.Error(), "untrusted remote diagnostic") {
						t.Error("terminal response not sanitized or was retryable")
					}
					cancel() // the engine closes its gate before cancelling this stream
				})
				got := c.handleSyncStream(ctx, server.PublicKey(), func(context.Context) *system.Info { return new(system.Info) }, func(*rpc.SyncResponse) error { t.Error("denied stream applied a map"); return nil }, backoff.NewExponentialBackOff())
				var permanent *backoff.PermanentError
				if code == codes.Unavailable {
					if interrupted != 0 || errors.As(got, &permanent) || status.Code(got) != code {
						t.Fatal("temporary unavailability classified as permanent authority loss")
					}
				} else if !errors.As(got, &permanent) || status.Code(permanent.Err) != code || interrupted != 1 {
					t.Fatalf("terminal gate closure or stop missing: %v", got)
				}
				if confirmed != 0 || transport.attempts != 1 {
					t.Fatal("false receipt or repeated stream")
				}
			})
		}
	}
}
