// signal_transport.go|shared/distributed/signal_transport.go|rev 4.0.0

package distributed

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"hash/fnv"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	log "github.com/sirupsen/logrus"

	signal "github.com/bitwisexornot/netbranch/shared/signal/proto"
)

const (
	signalConnectTimeout = 3 * time.Second
	signalReadInterval   = time.Second
	signalDeliveryLimit  = 2 * time.Second
	signalRetryMin       = 100 * time.Millisecond
	signalRetryMax       = 2 * time.Second
	signalDispatchers    = 4
	signalQueueDepth     = 16
	signalQueueBytesMax  = 16 * 1024 * 1024
	signalMaxPending     = 4096
	signalReceiptVersion = "NBA\x02"
)

var (
	ErrSignalTransportUnavailable = errors.New("HA Signal transport unavailable")
	ErrSignalNoSubscriber         = errors.New("HA Signal destination inbox unavailable")
)

// SignalTransport handles authenticated, best-effort cross-node delivery. The
// receiver must still compare the destination owner with its current lease
// before delivering the frame to a peer.
type SignalTransport struct {
	client  *redis.Client
	codec   signalEnvelopeCodec
	inbox   string
	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
	ready   atomic.Bool
	queues  [signalDispatchers]chan queuedSignal
	bytes   atomic.Int64
	replays signalReplayWindow
	handler func(context.Context, Owner, bool, *signal.EncryptedMessage) bool
	mu      sync.Mutex
	pending map[[sha256.Size]byte]chan bool
}

type queuedSignal struct {
	envelope signalEnvelope
	size     int64
	deadline time.Time
}

// NewSignalTransport waits for the exact Redis subscription acknowledgement
// before returning. The caller owns the Redis client and closes it after Close.
// The handler must honor its context. Frames for the same recipient are handled
// in receive order, with separate workers for independent recipient groups.
func NewSignalTransport(ctx context.Context, client *redis.Client, namespace, node string, secret []byte, handler func(context.Context, Owner, bool, *signal.EncryptedMessage) bool) (*SignalTransport, error) {
	if client == nil || handler == nil {
		return nil, errors.New("HA Signal requires a Redis client and a message handler")
	}
	codec, err := newSignalEnvelopeCodec(namespace, node, secret)
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(ctx)
	transport := &SignalTransport{
		client:  client,
		codec:   codec,
		inbox:   signalInbox(namespace, node),
		ctx:     lifetime,
		cancel:  cancel,
		handler: handler,
		pending: make(map[[sha256.Size]byte]chan bool),
	}
	sub, err := transport.subscribe()
	if err != nil {
		cancel()
		return nil, err
	}
	transport.ready.Store(true)
	transport.workers.Add(len(transport.queues) + 1)
	for i := range transport.queues {
		transport.queues[i] = make(chan queuedSignal, signalQueueDepth)
		go transport.deliver(transport.queues[i])
	}
	go transport.listen(sub)
	return transport, nil
}

// Available reports whether the node has an acknowledged subscription. It can
// change when Redis is unreachable or reconnects.
func (t *SignalTransport) Available() bool {
	return t.ctx.Err() == nil && t.ready.Load()
}

// Close stops delivering frames, releases the inbox and joins its workers.
func (t *SignalTransport) Close() error {
	t.cancel()
	t.workers.Wait()
	return nil
}

// Publish waits for an authenticated owner receipt after the stream write.
// On timeout the result is uncertain. Never retry an ambiguous dispatch here.
func (t *SignalTransport) Publish(ctx context.Context, recipient Owner, senderAuthenticated bool, msg *signal.EncryptedMessage) error {
	if !t.Available() || ctx.Err() != nil {
		return ErrSignalTransportUnavailable
	}
	frame, err := t.codec.seal(time.Now(), recipient, senderAuthenticated, msg)
	if err != nil {
		return err
	}
	publishCtx, cancel := context.WithTimeout(ctx, signalDeliveryLimit)
	defer cancel()
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	id := [sha256.Size]byte(frame[len(frame)-sha256.Size:])
	receipt := make(chan bool, 1)
	t.mu.Lock()
	if len(t.pending) >= signalMaxPending || t.pending[id] != nil {
		t.mu.Unlock()
		return ErrSignalTransportUnavailable
	}
	t.pending[id] = receipt
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.pending, id)
		t.mu.Unlock()
	}()
	count, err := t.client.Publish(publishCtx, signalInbox(t.codec.namespace, recipient.Node), frame).Result()
	if err != nil {
		return ErrSignalTransportUnavailable
	}
	if count == 0 {
		return ErrSignalNoSubscriber
	}
	if count != 1 {
		return ErrSignalTransportUnavailable
	}
	select {
	case accepted := <-receipt:
		if accepted && t.Available() && publishCtx.Err() == nil {
			return nil
		}
	case <-publishCtx.Done():
	}
	return ErrSignalTransportUnavailable
}

// The request MAC covers the origin, namespace, destination lease, nonce,
// timestamp, authentication flags and encrypted message. A different domain
// binds this receipt to that exact frame without echoing the message.
func (t *SignalTransport) receipt(id [sha256.Size]byte, accepted bool) []byte {
	buf := make([]byte, 0, len(signalReceiptVersion)+2*sha256.Size+1)
	buf = append(buf, signalReceiptVersion...)
	buf = append(buf, id[:]...)
	var status byte
	if accepted {
		status = 1
	}
	buf = append(buf, status)
	mac := hmac.New(sha256.New, t.codec.key[:])
	_, _ = mac.Write(buf)
	return mac.Sum(buf)
}

func (t *SignalTransport) resolveReceipt(payload string) {
	const status = len(signalReceiptVersion) + sha256.Size
	if len(payload) != status+1+sha256.Size || payload[status] > 1 {
		return
	}
	id := [sha256.Size]byte([]byte(payload[len(signalReceiptVersion):status]))
	accepted := payload[status] == 1
	if !hmac.Equal([]byte(payload), t.receipt(id, accepted)) {
		return
	}
	t.mu.Lock()
	if ch := t.pending[id]; ch != nil {
		delete(t.pending, id)
		ch <- accepted
	}
	t.mu.Unlock()
}

func signalInbox(namespace, node string) string {
	return NamespaceKey(namespace, "signal", "inbox", node)
}

func (t *SignalTransport) subscribe() (*redis.PubSub, error) {
	ctx, cancel := context.WithTimeout(t.ctx, signalConnectTimeout)
	defer cancel()
	sub := t.client.Subscribe(ctx)
	if err := sub.Subscribe(ctx, t.inbox); err != nil {
		_ = sub.Close()
		return nil, ErrSignalTransportUnavailable
	}
	response, err := sub.ReceiveTimeout(ctx, signalConnectTimeout)
	ack, valid := response.(*redis.Subscription)
	if err != nil || !valid || ack.Kind != "subscribe" || ack.Channel != t.inbox || ack.Count != 1 {
		_ = sub.Close()
		return nil, ErrSignalTransportUnavailable
	}
	return sub, nil
}

func (t *SignalTransport) listen(sub *redis.PubSub) {
	defer t.workers.Done()
	defer func() {
		t.ready.Store(false)
		for _, queue := range t.queues {
			close(queue)
		}
	}()

	for {
		t.receive(sub)
		t.ready.Store(false)
		_ = sub.Close()
		if t.ctx.Err() != nil {
			return
		}
		log.Warn("HA Signal inbox disconnected")
		sub = t.reconnect()
		if sub == nil {
			return
		}
		t.ready.Store(true)
		log.Info("HA Signal inbox reconnected")
	}
}

func (t *SignalTransport) reconnect() *redis.PubSub {
	for delay := signalRetryMin; t.ctx.Err() == nil; delay = min(2*delay, signalRetryMax) {
		jitter := rand.N(delay / 4)
		timer := time.NewTimer(min(delay+jitter, signalRetryMax))
		select {
		case <-t.ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		if sub, err := t.subscribe(); err == nil {
			return sub
		}
	}
	return nil
}

func (t *SignalTransport) receive(sub *redis.PubSub) {
	pingSent := false
	for t.ctx.Err() == nil {
		ctx, cancel := context.WithTimeout(t.ctx, signalConnectTimeout)
		item, err := sub.ReceiveTimeout(ctx, signalReadInterval)
		cancel()
		if err != nil {
			var networkErr net.Error
			if t.ctx.Err() != nil || pingSent || !errors.As(err, &networkErr) || !networkErr.Timeout() {
				return
			}
			// An idle subscription needs a heartbeat to distinguish a quiet
			// cluster from a half-open connection.
			pingCtx, cancel := context.WithTimeout(t.ctx, signalReadInterval)
			err = sub.Ping(pingCtx)
			cancel()
			if err != nil {
				return
			}
			pingSent = true
			continue
		}
		pingSent = false
		if msg, ok := item.(*redis.Message); ok && msg.Channel == t.inbox {
			t.enqueue(msg.Payload)
		}
	}
}

func (t *SignalTransport) enqueue(payload string) {
	if len(payload) >= len(signalReceiptVersion) && payload[:len(signalReceiptVersion)] == signalReceiptVersion {
		t.resolveReceipt(payload)
		return
	}
	if len(payload) > signalEnvelopeMax {
		return
	}
	now := time.Now()
	envelope, err := t.codec.open(now, []byte(payload))
	if err != nil || !t.replays.remember(now, envelope.nonce) {
		return
	}
	size := int64(len(payload))
	if t.bytes.Add(size) > signalQueueBytesMax {
		t.bytes.Add(-size)
		return
	}
	index := fnv.New32a()
	_, _ = index.Write([]byte(envelope.message.RemoteKey))
	queue := t.queues[index.Sum32()%signalDispatchers]
	select {
	case queue <- queuedSignal{envelope: envelope, size: size, deadline: now.Add(signalDeliveryLimit)}:
	case <-t.ctx.Done():
		t.bytes.Add(-size)
	default:
		t.bytes.Add(-size)
	}
}

func (t *SignalTransport) deliver(queue <-chan queuedSignal) {
	defer t.workers.Done()
	for item := range queue {
		if t.ctx.Err() == nil {
			envelope := item.envelope
			deadline := item.deadline
			if envelope.expires.Before(deadline) {
				deadline = envelope.expires
			}
			ctx, cancel := context.WithDeadline(t.ctx, deadline)
			if ctx.Err() == nil {
				accepted := t.handler(ctx, envelope.owner, envelope.senderAuthenticated, envelope.message)
				if ctx.Err() == nil {
					// A lost reply becomes Unavailable at the caller's deadline.
					reply := t.receipt(envelope.requestMAC, accepted)
					_ = t.client.Publish(ctx, signalInbox(t.codec.namespace, envelope.origin), reply).Err()
				}
			}
			cancel()
		}
		t.bytes.Add(-item.size)
	}
}
