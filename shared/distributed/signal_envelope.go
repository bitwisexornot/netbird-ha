// signal_envelope.go|shared/distributed/signal_envelope.go|rev 4.0.0

package distributed

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/protobuf/proto"

	signal "github.com/bitwisexornot/netbranch/shared/signal/proto"
)

const (
	signalWireVersion     = "NBS\x02"
	signalNonceSize       = 16
	signalComponentMax    = 128
	signalMessageMax      = 4 * 1024 * 1024 // gRPC's default receive limit
	signalEnvelopeMax     = signalMessageMax + 512
	signalLifetime        = 15 * time.Second
	signalFutureTolerance = 5 * time.Second
	signalReplayCapacity  = 65536
)

var errInvalidSignalEnvelope = errors.New("invalid HA Signal envelope")

type signalEnvelope struct {
	origin              string
	requestMAC          [sha256.Size]byte
	owner               Owner
	senderAuthenticated bool
	message             *signal.EncryptedMessage
	nonce               [signalNonceSize]byte
	expires             time.Time
}

type signalEnvelopeCodec struct {
	namespace string
	node      string
	key       [sha256.Size]byte
}

func newSignalEnvelopeCodec(namespace, node string, key []byte) (signalEnvelopeCodec, error) {
	var blankKey [sha256.Size]byte
	if !validComponent(namespace, signalComponentMax) || !validComponent(node, signalComponentMax) || len(key) != sha256.Size || bytes.Equal(key, blankKey[:]) {
		return signalEnvelopeCodec{}, errors.New("HA Signal requires valid namespace, node and signing key")
	}
	codec := signalEnvelopeCodec{namespace: namespace, node: node}
	copy(codec.key[:], key)
	return codec, nil
}

// seal encodes the envelope without changing the encrypted protobuf. The
// MAC covers the entire frame, including the sender, recipient and auth state.
func (c signalEnvelopeCodec) seal(now time.Time, owner Owner, senderAuthenticated bool, msg *signal.EncryptedMessage) ([]byte, error) {
	if !owner.valid() || !validSignalMessage(msg) {
		return nil, errInvalidSignalEnvelope
	}
	var nonce [signalNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, errors.New("generate HA Signal envelope nonce")
	}
	var flags byte
	if owner.Authenticated {
		flags |= 1
	}
	if senderAuthenticated {
		flags |= 2
	}
	frame := make([]byte, 0, signalEnvelopeMax-signalMessageMax+proto.Size(msg))
	frame = append(frame, signalWireVersion...)
	frame = binary.BigEndian.AppendUint64(frame, uint64(now.UnixMilli()))
	frame = append(frame, flags)
	frame = append(frame, nonce[:]...)
	for _, component := range []string{c.namespace, c.node, owner.Node} {
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(component)))
		frame = append(frame, component...)
	}
	frame = append(frame, owner.Token...)
	frame, err := proto.MarshalOptions{}.MarshalAppend(frame, msg)
	if err != nil || len(frame) > signalEnvelopeMax-sha256.Size {
		return nil, errInvalidSignalEnvelope
	}
	mac := hmac.New(sha256.New, c.key[:])
	_, _ = mac.Write(frame)
	return mac.Sum(frame), nil
}

// open validates the signed frame before decoding any received protobuf.
func (c signalEnvelopeCodec) open(now time.Time, frame []byte) (signalEnvelope, error) {
	const fixedHeader = len(signalWireVersion) + 8 + 1 + signalNonceSize
	if len(frame) <= fixedHeader+3*2+tokenSize+sha256.Size || len(frame) > signalEnvelopeMax {
		return signalEnvelope{}, errInvalidSignalEnvelope
	}
	signed, signature := frame[:len(frame)-sha256.Size], frame[len(frame)-sha256.Size:]
	mac := hmac.New(sha256.New, c.key[:])
	_, _ = mac.Write(signed)
	if !hmac.Equal(mac.Sum(nil), signature) || string(signed[:len(signalWireVersion)]) != signalWireVersion {
		return signalEnvelope{}, errInvalidSignalEnvelope
	}
	issued := time.UnixMilli(int64(binary.BigEndian.Uint64(signed[len(signalWireVersion):])))
	expires := issued.Add(signalLifetime)
	flags := signed[len(signalWireVersion)+8]
	if flags&^byte(3) != 0 || issued.After(now.Add(signalFutureTolerance)) || !now.Before(expires) {
		return signalEnvelope{}, errInvalidSignalEnvelope
	}
	components := [3]string{}
	payload := signed[fixedHeader:]
	for i := range components {
		if len(payload) < 2 {
			return signalEnvelope{}, errInvalidSignalEnvelope
		}
		length := int(binary.BigEndian.Uint16(payload))
		if length == 0 || length > signalComponentMax || length > len(payload)-2 {
			return signalEnvelope{}, errInvalidSignalEnvelope
		}
		components[i] = string(payload[2 : 2+length])
		payload = payload[2+length:]
	}
	if components[0] != c.namespace || !validComponent(components[1], signalComponentMax) || components[2] != c.node || len(payload) <= tokenSize || len(payload)-tokenSize > signalMessageMax {
		return signalEnvelope{}, errInvalidSignalEnvelope
	}
	token, rawMessage := string(payload[:tokenSize]), payload[tokenSize:]
	if !validOwnerToken(token) {
		return signalEnvelope{}, errInvalidSignalEnvelope
	}
	msg := &signal.EncryptedMessage{}
	if err := (proto.UnmarshalOptions{RecursionLimit: 8}).Unmarshal(rawMessage, msg); err != nil || !validSignalMessage(msg) {
		return signalEnvelope{}, errInvalidSignalEnvelope
	}
	envelope := signalEnvelope{
		origin:              components[1],
		requestMAC:          [sha256.Size]byte(signature),
		owner:               Owner{Node: c.node, Token: token, Authenticated: flags&1 != 0},
		senderAuthenticated: flags&2 != 0,
		message:             msg,
		expires:             expires,
	}
	copy(envelope.nonce[:], signed[fixedHeader-signalNonceSize:fixedHeader])
	return envelope, nil
}

func validSignalMessage(msg *signal.EncryptedMessage) bool {
	return msg != nil && proto.Size(msg) <= signalMessageMax && validSignalPeerKey(msg.Key) && validSignalPeerKey(msg.RemoteKey)
}

func validSignalPeerKey(key string) bool {
	if len(key) != 44 {
		return false
	}
	decoded, err := wgtypes.ParseKey(key)
	return err == nil && decoded.String() == key
}

// A single subscriber goroutine owns the cache. Entries remain for the entire
// acceptance window after receipt, including the permitted future clock skew.
// A fixed bound refuses excess new frames instead of evicting live nonces.
type signalReplayWindow struct {
	seen    map[[signalNonceSize]byte]struct{}
	entries []signalReplayEntry
	front   int
}

type signalReplayEntry struct {
	nonce [signalNonceSize]byte
	until time.Time
}

func (w *signalReplayWindow) remember(now time.Time, nonce [signalNonceSize]byte) bool {
	if w.seen == nil {
		w.seen = make(map[[signalNonceSize]byte]struct{})
	}
	for len(w.seen) > 0 && !now.Before(w.entries[w.front].until) {
		delete(w.seen, w.entries[w.front].nonce)
		w.front = (w.front + 1) % signalReplayCapacity
	}
	if _, exists := w.seen[nonce]; exists || len(w.seen) >= signalReplayCapacity {
		return false
	}
	index := (w.front + len(w.seen)) % signalReplayCapacity
	entry := signalReplayEntry{nonce: nonce, until: now.Add(signalLifetime + signalFutureTolerance)}
	if index == len(w.entries) {
		w.entries = append(w.entries, entry)
	} else {
		w.entries[index] = entry
	}
	w.seen[nonce] = struct{}{}
	return true
}
