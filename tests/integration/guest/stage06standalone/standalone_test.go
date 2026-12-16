// standalone_test.go|tests/integration/guest/stage06standalone/standalone_test.go|rev 0.85.1

//go:build stage06_standalone

package stage06standalone

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"net"
	"net/http"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	"github.com/bitwisexornot/netbranch/encryption"
	management "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/relay"
	signal "github.com/bitwisexornot/netbranch/shared/signal/proto"
)

var edge = flag.String("edge", "", "isolated TLS edge host and port")
var caFile = flag.String("ca", "", "fixture CA certificate")

func dial(t *testing.T, target string, creds credentials.TransportCredentials) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(creds))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func serverKey(t *testing.T, conn *grpc.ClientConn) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	response, err := management.NewManagementServiceClient(conn).GetServerKey(ctx, &management.Empty{})
	require.NoError(t, err)
	_, err = wgtypes.ParseKey(response.GetKey())
	require.NoError(t, err)
	return response.GetKey()
}

func verifySignal(t *testing.T, conn *grpc.ClientConn) {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	peer := key.PublicKey().String()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client := signal.NewSignalExchangeClient(conn)
	stream, err := client.ConnectStream(metadata.AppendToOutgoingContext(ctx, signal.HeaderId, peer))
	require.NoError(t, err)
	headers, err := stream.Header()
	require.NoError(t, err)
	require.Equal(t, []string{"1"}, headers.Get(signal.HeaderRegistered))
	const nonce = "native-standalone-signal"
	sealed, err := encryption.EncryptMessage(key.PublicKey(), key, &signal.Body{Payload: nonce})
	require.NoError(t, err)
	_, err = client.Send(ctx, &signal.EncryptedMessage{Key: peer, RemoteKey: peer, Body: sealed})
	require.NoError(t, err)
	result, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, peer, result.GetKey())
	require.Equal(t, peer, result.GetRemoteKey())
	var body signal.Body
	require.NoError(t, encryption.DecryptMessage(key.PublicKey(), key, result.GetBody(), &body))
	require.Equal(t, nonce, body.GetPayload())
}

func TestStage06StandaloneEdge(t *testing.T) {
	require.NotEmpty(t, *edge)
	ca, err := os.ReadFile(*caFile)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(ca))
	tlsConfig := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	external := dial(t, *edge, credentials.NewTLS(tlsConfig.Clone()))

	t.Run("management_h2_without_secondary_port", func(t *testing.T) {
		require.NotEmpty(t, serverKey(t, external))
		conn, err := net.DialTimeout("tcp4", "127.0.0.2:33073", 3*time.Second)
		if conn != nil {
			_ = conn.Close()
		}
		require.ErrorIs(t, err, syscall.ECONNREFUSED)
	})
	t.Run("signal_stream_without_secondary_port", func(t *testing.T) {
		verifySignal(t, external)
		conn, err := net.DialTimeout("tcp4", "127.0.0.1:10000", 3*time.Second)
		if conn != nil {
			_ = conn.Close()
		}
		require.ErrorIs(t, err, syscall.ECONNREFUSED)
	})
	t.Run("relay_websocket_upgrade", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		transport := &http.Transport{TLSClientConfig: tlsConfig.Clone()}
		defer transport.CloseIdleConnections()
		conn, response, err := websocket.Dial(ctx, "wss://"+*edge+relay.WebSocketURLPath, &websocket.DialOptions{
			HTTPClient: &http.Client{Transport: transport},
		})
		require.NoError(t, err)
		defer func() { _ = conn.CloseNow() }()
		require.Equal(t, http.StatusSwitchingProtocols, response.StatusCode)
	})
}
