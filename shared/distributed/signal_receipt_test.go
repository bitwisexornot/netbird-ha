// signal_receipt_test.go|shared/distributed/signal_receipt_test.go|rev 4.0.0

package distributed

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"flag"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	signal "github.com/bitwisexornot/netbranch/shared/signal/proto"
)

var redisConfigPath = flag.String("signal-ha-redis-config", "", "absolute path to protected integration-test Redis settings")

func TestSignalReceiptAuthentication(t *testing.T) {
	codec, err := newSignalEnvelopeCodec("site", "sender", bytes.Repeat([]byte{42}, sha256.Size))
	require.NoError(t, err)
	id := sha256.Sum256([]byte("request"))
	accepted := make(chan bool, 1)
	transport := SignalTransport{codec: codec, pending: map[[sha256.Size]byte]chan bool{id: accepted}}
	ack := transport.receipt(id, true)
	for i := range ack {
		forged := bytes.Clone(ack)
		forged[i] ^= 1
		transport.enqueue(string(forged))
		require.Empty(t, accepted)
	}
	transport.enqueue(string(ack))
	require.True(t, <-accepted)
	transport.enqueue(string(ack))
	require.Empty(t, accepted)
	require.Empty(t, transport.pending)
}

func TestSignalRedisOwnerReceipt(t *testing.T) {
	if *redisConfigPath == "" {
		t.Skip("requires an enrolled Redis endpoint")
	}
	cfg, err := LoadConfig(*redisConfigPath)
	require.NoError(t, err)
	client, err := NewClient(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	scope, err := NewToken()
	require.NoError(t, err)
	owner := Owner{Node: "receiver", Token: strings.Repeat("ab", 16), Authenticated: true}
	message := &signal.EncryptedMessage{
		Key:       base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		RemoteKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
		Body:      []byte("expected"),
	}
	node := func(name string) *SignalTransport {
		transport, e := NewSignalTransport(t.Context(), client.Client, scope, name, client.SigningKey(), func(ctx context.Context, expected Owner, authenticated bool, m *signal.EncryptedMessage) bool {
			return name == owner.Node && expected == owner && authenticated && bytes.Equal(m.Body, message.Body) && ctx.Err() == nil
		})
		require.NoError(t, e)
		t.Cleanup(func() { _ = transport.Close() })
		return transport
	}
	sender := node("sender")
	require.ErrorIs(t, sender.Publish(t.Context(), owner, true, message), ErrSignalNoSubscriber)
	receiver := node(owner.Node)
	require.NoError(t, sender.Publish(t.Context(), owner, true, message))
	require.ErrorIs(t, sender.Publish(t.Context(), owner, false, message), ErrSignalTransportUnavailable)
	stale := owner
	stale.Token = strings.Repeat("cd", 16)
	require.ErrorIs(t, sender.Publish(t.Context(), stale, true, message), ErrSignalTransportUnavailable)
	// Exhaust the receiver's byte budget. Redis still accepts the publish but
	// the owner cannot dispatch the frame. No success may be reported.
	receiver.bytes.Add(signalQueueBytesMax)
	short, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	err = sender.Publish(short, owner, true, message)
	cancel()
	receiver.bytes.Add(-signalQueueBytesMax)
	require.ErrorIs(t, err, ErrSignalTransportUnavailable)
	require.NoError(t, sender.Publish(t.Context(), owner, true, message))
	sender.mu.Lock()
	pending := len(sender.pending)
	sender.mu.Unlock()
	require.Zero(t, pending)
}
