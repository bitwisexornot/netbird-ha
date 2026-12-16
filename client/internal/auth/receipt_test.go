// receipt_test.go | client/internal/auth/receipt_test.go | rev 1.0.0
package auth

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bitwisexornot/netbranch/client/system"
	"github.com/bitwisexornot/netbranch/encryption"
	mgm "github.com/bitwisexornot/netbranch/shared/management/client"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
)

type receiptFixture struct {
	rpc.UnimplementedManagementServiceServer
	server, peer  wgtypes.Key
	mu            sync.Mutex
	operation     string
	writes, reads int
	unavailable   bool
}

func (s *receiptFixture) GetServerKey(context.Context, *rpc.Empty) (*rpc.ServerKeyResponse, error) {
	return &rpc.ServerKeyResponse{Key: s.server.PublicKey().String()}, nil
}
func (s *receiptFixture) encrypted(reply *rpc.LoginResponse) (*rpc.EncryptedMessage, error) {
	body, err := encryption.EncryptMessage(s.peer, s.server, reply)
	return &rpc.EncryptedMessage{WgPubKey: s.server.PublicKey().String(), Body: body}, err
}
func (s *receiptFixture) Login(ctx context.Context, in *rpc.EncryptedMessage) (*rpc.EncryptedMessage, error) {
	req := new(rpc.LoginRequest)
	if encryption.DecryptMessage(s.peer, s.server, in.Body, req) != nil || req.IdentityProtocol != 2 || req.SetupKey != "" || in.WgPubKey != s.peer.String() {
		return nil, status.Error(codes.PermissionDenied, "invalid envelope")
	}
	if req.JwtToken == "" {
		if req.OperationId != "" {
			return nil, status.Error(codes.InvalidArgument, "reconnect attempted mutation")
		}
		return s.encrypted(&rpc.LoginResponse{SessionExpiresAt: timestamppb.New(time.Now().Add(time.Minute))})
	}
	if _, err := uuid.Parse(req.OperationId); err != nil {
		return nil, status.Error(codes.InvalidArgument, "missing operation")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	s.operation = req.OperationId
	return nil, status.Error(codes.Unavailable, "lost write acknowledgement")
}
func (s *receiptFixture) ReceiptStatus(ctx context.Context, in *rpc.EncryptedMessage) (*rpc.EncryptedMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req := new(rpc.ReceiptStatusRequest)
	if encryption.DecryptMessage(s.peer, s.server, in.Body, req) != nil || req.IdentityProtocol != 2 || req.OperationId != s.operation || req.Kind != "register" || in.WgPubKey != s.peer.String() {
		return nil, status.Error(codes.PermissionDenied, "unexpected receipt request")
	}
	s.reads++
	if s.unavailable {
		return nil, status.Error(codes.Unavailable, "disconnected")
	}
	body, err := encryption.EncryptMessage(s.peer, s.server, &rpc.ReceiptStatusResponse{Committed: true, SessionExpiresAt: timestamppb.New(time.Now().Add(time.Minute))})
	return &rpc.EncryptedMessage{WgPubKey: s.server.PublicKey().String(), Body: body}, err
}

func TestMutationRecovery(t *testing.T) {
	peer, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	private, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	service := grpc.NewServer()
	mock := &receiptFixture{peer: peer.PublicKey(), server: private, unavailable: true}
	rpc.RegisterManagementServiceServer(service, mock)
	served := make(chan error, 1)
	go func() { served <- service.Serve(listener) }()
	defer func() {
		service.Stop()
		if err := <-served; err != nil && err != grpc.ErrServerStopped {
			t.Errorf("serve receipt fixture: %v", err)
		}
	}()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ctx = mgm.WithMutationJournal(ctx, dir, "https://management.invalid", "issuer", "account", time.Now().Add(5*time.Minute))
	c, err := mgm.NewClient(ctx, listener.Addr().String(), peer, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	info := system.GetInfo(ctx)
	if _, err = c.Login(info, nil, nil); err != nil {
		t.Fatal("proof-only reconnect", err)
	}
	if _, err = c.RegisterContext(ctx, "", "fixture-proof", info, nil, nil); status.Code(err) != codes.Aborted {
		t.Fatal("unknown write accepted", err)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.pending", "*.json"))
	if err != nil || len(paths) != 1 {
		t.Fatal("missing pending operation")
	}
	data, err := os.ReadFile(paths[0])
	if err != nil || strings.Contains(string(data), "fixture-proof") || strings.Contains(string(data), peer.String()) {
		t.Fatal("journal contains private data")
	}
	if !bytes.Contains(data, []byte(`"requestDigest"`)) || !bytes.Contains(data, []byte(`"localProof"`)) {
		t.Fatal("unbound mutation journal")
	}
	modified := bytes.Replace(data, []byte(`"register"`), []byte(`"extend"`), 1)
	if err = os.WriteFile(paths[0], modified, 0600); err != nil {
		t.Fatal(err)
	}
	if err = c.ReconcileMutation(ctx); status.Code(err) != codes.Aborted {
		t.Fatal("tampered mutation accepted")
	}
	if err = os.WriteFile(paths[0], data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = c.RegisterContext(ctx, "", "replacement-proof", info, nil, nil); status.Code(err) != codes.Aborted {
		t.Fatal("uncertain registration replayed", err)
	}
	mock.mu.Lock()
	mock.unavailable = false
	mock.mu.Unlock()
	if err = c.ReconcileMutation(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(paths[0]); !os.IsNotExist(err) {
		t.Fatal("recovered operation remains pending")
	}
	terminal, err := os.ReadFile(filepath.Dir(paths[0]) + ".committed")
	if err != nil || !bytes.Contains(terminal, []byte(`"leaseDeadline"`)) || bytes.Contains(terminal, []byte("fixture-proof")) {
		t.Fatal("no durable secret-free terminal record")
	}
	path := filepath.Dir(paths[0]) + ".committed"
	if err = os.WriteFile(path, bytes.Replace(terminal, []byte(`"register"`), []byte(`"extend"`), 1), 0600); err != nil {
		t.Fatal(err)
	}
	if err = c.ReconcileMutation(ctx); status.Code(err) != codes.Aborted {
		t.Fatal("tampered committed receipt accepted")
	}
	if err = os.WriteFile(path, terminal, 0600); err != nil {
		t.Fatal(err)
	}
	if err = c.ReconcileMutation(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = c.RegisterContext(ctx, "", "deliberate-proof", info, nil, nil); err != nil {
		t.Fatal("inline recovery failed", err)
	}
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.writes != 2 || mock.reads != 4 {
		t.Errorf("unexpected writes=%d reads=%d", mock.writes, mock.reads)
	}
}
