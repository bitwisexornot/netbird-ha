// live_tls_test.go|tests/integration/guest/signalha/live_tls_test.go|rev 4.0.0

//go:build stage04_signal && linux

package signalha

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/bitwisexornot/netbranch/shared/distributed"
	"github.com/bitwisexornot/netbranch/shared/peerauth"
	signal "github.com/bitwisexornot/netbranch/shared/signal/proto"
)

var tlsPair = flag.String("tls-pair", "", "protected QEMU lab fixture for two installed TLS Signal servers")

func TestSignalOwnerTLS(t *testing.T) {
	if *tlsPair == "" {
		t.Skip("requires two QEMU Signal servers")
	}
	info, err := exec.Command("systemd-detect-virt", "--vm").Output()
	require.NoError(t, err)
	require.Equal(t, "qemu", strings.TrimSpace(string(info)))
	var pair struct {
		Left   string
		Right  string
		Port   int
		Issuer string
	}
	raw, err := distributed.ReadPrivateFile(*tlsPair, 4096)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &pair))
	require.NotEqual(t, pair.Left, pair.Right)
	require.Positive(t, pair.Port)
	require.LessOrEqual(t, pair.Port, 65535)
	connect := func(host string) node {
		require.True(t, strings.HasSuffix(host, ".example"))
		client, e := grpc.NewClient("passthrough:///"+endpoint(host, pair.Port),
			grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: host})))
		require.NoError(t, e)
		t.Cleanup(func() { _ = client.Close() })
		return node{host: host, client: signal.NewSignalExchangeClient(client)}
	}
	left, right := connect(pair.Left), connect(pair.Right)
	key, err := distributed.ReadPrivateFile(pair.Issuer, 16384)
	require.NoError(t, err)
	defer clear(key)
	issuer, err := peerauth.ParseSigningKeyPEM(key)
	require.NoError(t, err)
	defer clear(issuer)
	a, b := newPeer(t, issuer), newPeer(t, issuer)
	aStream := left.open(t, a, codes.OK)
	bStream := right.open(t, b, codes.OK)
	require.NoError(t, left.send(t, a, b, "left-to-right"))
	expectMessage(t, bStream, a, b, "left-to-right")
	require.NoError(t, right.send(t, b, a, "right-to-left"))
	expectMessage(t, aStream, b, a, "right-to-left")
	absent := newPeer(t, issuer)
	require.Equal(t, codes.Unavailable, status.Code(left.send(t, a, absent, "unowned")))
}
