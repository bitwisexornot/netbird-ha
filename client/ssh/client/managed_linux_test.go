// managed_linux_test.go|client/ssh/client/managed_linux_test.go|rev 4.1.0
//go:build linux && !android

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"

	"github.com/bitwisexornot/netbranch/client/internal/ipcauth"
	"github.com/bitwisexornot/netbranch/client/proto"
)

type mappedDaemon struct {
	proto.UnimplementedDaemonServiceServer
	key []byte
}

func (d mappedDaemon) GetPeerSSHHostKey(_ context.Context, request *proto.GetPeerSSHHostKeyRequest) (*proto.GetPeerSSHHostKeyResponse, error) {
	switch request.GetPeerAddress() {
	case "mapped.example":
		return &proto.GetPeerSSHHostKeyResponse{Found: true, SshHostKey: d.key}, nil
	case "malformed.example":
		return &proto.GetPeerSSHHostKeyResponse{Found: true, SshHostKey: []byte("malformed")}, nil
	default:
		return &proto.GetPeerSSHHostKeyResponse{}, nil
	}
}

func TestSSHPreflightRequiresProtectedPeerKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "daemon.sock")
	l, err := net.Listen("unix", path)
	require.NoError(t, err)
	s := grpc.NewServer(grpc.Creds(ipcauth.NewTransportCredentials()))
	proto.RegisterDaemonServiceServer(s, mappedDaemon{key: ssh.MarshalAuthorizedKey(key)})
	go func() { _ = s.Serve(l) }()
	t.Cleanup(s.Stop)
	addr := "unix://" + path
	require.False(t, mappedSSHHost(t.Context(), "missing.example", addr))
	require.False(t, mappedSSHHost(t.Context(), "malformed.example", addr))
	require.Equal(t, os.Geteuid() == 0, mappedSSHHost(t.Context(), "mapped.example", addr))
}
