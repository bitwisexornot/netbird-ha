// signal_envelope_test.go|shared/distributed/signal_envelope_test.go|rev 1.0.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package distributed

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	signal "github.com/netbirdio/netbird/shared/signal/proto"
)

func TestSignalEnvelopeAuthentication(t *testing.T) {
	now := time.Unix(1786704000, 0)
	key := bytes.Repeat([]byte{0xa9}, sha256.Size)
	sender, err := newSignalEnvelopeCodec("blue:cluster", "sender", key)
	require.NoError(t, err)
	receiver, err := newSignalEnvelopeCodec("blue:cluster", "recipient", key)
	require.NoError(t, err)
	owner := Owner{Node: "recipient", Token: strings.Repeat("ab", 16), Authenticated: true}
	message := &signal.EncryptedMessage{
		Key:       base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		RemoteKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
		Body:      []byte{0, 128, 255, 47},
	}
	frame, err := sender.seal(now, owner, true, message)
	require.NoError(t, err)
	received, err := receiver.open(now.Add(time.Second), frame)
	require.NoError(t, err)
	require.Equal(t, owner, received.owner)
	require.True(t, received.senderAuthenticated)
	require.True(t, proto.Equal(message, received.message))

	otherNamespace, err := newSignalEnvelopeCodec("blue_cluster", "recipient", key)
	require.NoError(t, err)
	_, err = otherNamespace.open(now, frame)
	require.ErrorIs(t, err, errInvalidSignalEnvelope)
	otherNode, err := newSignalEnvelopeCodec("blue:cluster", "other", key)
	require.NoError(t, err)
	_, err = otherNode.open(now, frame)
	require.ErrorIs(t, err, errInvalidSignalEnvelope)
	otherKey, err := newSignalEnvelopeCodec("blue:cluster", "recipient", bytes.Repeat([]byte{0xbc}, sha256.Size))
	require.NoError(t, err)
	_, err = otherKey.open(now, frame)
	require.ErrorIs(t, err, errInvalidSignalEnvelope)
	_, err = newSignalEnvelopeCodec("blue:cluster", "recipient", make([]byte, sha256.Size))
	require.Error(t, err)

	_, err = receiver.open(now, frame[:len(frame)-sha256.Size])
	require.ErrorIs(t, err, errInvalidSignalEnvelope)
	_, err = receiver.open(now.Add(signalLifetime), frame)
	require.ErrorIs(t, err, errInvalidSignalEnvelope)
	_, err = receiver.open(now.Add(-signalFutureTolerance-time.Second), frame)
	require.ErrorIs(t, err, errInvalidSignalEnvelope)
	_, err = receiver.open(now, make([]byte, signalEnvelopeMax+1))
	require.ErrorIs(t, err, errInvalidSignalEnvelope)

	for name, field := range map[string][]byte{
		"namespace":         []byte("blue:cluster"),
		"sender node":       []byte("sender"),
		"recipient node":    []byte("recipient"),
		"recipient session": []byte(owner.Token),
		"source peer":       []byte(message.Key),
		"recipient peer":    []byte(message.RemoteKey),
		"opaque body":       message.Body,
	} {
		t.Run(name, func(t *testing.T) {
			modified := bytes.Clone(frame)
			offset := bytes.Index(modified, field)
			require.NotEqual(t, -1, offset)
			modified[offset] ^= 1
			_, err := receiver.open(now, modified)
			require.ErrorIs(t, err, errInvalidSignalEnvelope)
		})
	}
	modified := bytes.Clone(frame)
	modified[len(signalWireVersion)+8] ^= 2
	_, err = receiver.open(now, modified)
	require.ErrorIs(t, err, errInvalidSignalEnvelope)

	nonCanonical := proto.Clone(message).(*signal.EncryptedMessage)
	nonCanonical.Key = nonCanonical.Key[:43] + "\n"
	_, err = sender.seal(now, owner, true, nonCanonical)
	require.ErrorIs(t, err, errInvalidSignalEnvelope)
}

func TestSignalReplayWindowBoundAndExpiry(t *testing.T) {
	now := time.Unix(1786704000, 0)
	window := signalReplayWindow{}
	var original [signalNonceSize]byte
	require.True(t, window.remember(now, original))
	require.False(t, window.remember(now.Add(time.Second), original))
	for i := 1; i < signalReplayCapacity; i++ {
		nonce := original
		binary.BigEndian.PutUint64(nonce[:], uint64(i))
		require.True(t, window.remember(now, nonce))
	}
	extra := original
	binary.BigEndian.PutUint64(extra[:], signalReplayCapacity)
	beforeExpiry := now.Add(signalLifetime + signalFutureTolerance - time.Nanosecond)
	require.False(t, window.remember(beforeExpiry, extra))
	require.False(t, window.remember(beforeExpiry, original))
	require.True(t, window.remember(now.Add(signalLifetime+signalFutureTolerance), original))
	require.Len(t, window.seen, 1)
}
