// send_context_test.go|signal/peer/send_context_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package peer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/signal/proto"
)

type blockedSendStream struct {
	proto.SignalExchange_ConnectStreamServer
	ctx     context.Context
	entered chan struct{}
	release <-chan struct{}
}

func (s blockedSendStream) Context() context.Context { return s.ctx }

func (s blockedSendStream) Send(*proto.EncryptedMessage) error {
	s.entered <- struct{}{}
	select {
	case <-s.ctx.Done():
		return s.ctx.Err()
	case <-s.release:
		return nil
	}
}

func TestSendContextBoundsBlockedWriter(t *testing.T) {
	ctx, closeStream := context.WithCancel(context.Background())
	defer closeStream()
	stream := blockedSendStream{ctx: ctx, entered: make(chan struct{}, 2)}
	p := NewPeer("peer", stream, closeStream)

	first := make(chan error, 1)
	go func() {
		first <- p.SendContext(context.Background(), &proto.EncryptedMessage{}, 2*time.Second, nil)
	}()
	select {
	case <-stream.entered:
	case <-time.After(time.Second):
		t.Fatal("the initial write did not start")
	}

	waiterCtx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, p.SendContext(waiterCtx, &proto.EncryptedMessage{}, 2*time.Second, nil), context.DeadlineExceeded)
	require.NoError(t, ctx.Err(), "a cancelled waiter must leave the active stream open")

	select {
	case err := <-first:
		require.Error(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("the active write exceeded its deadline")
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("a blocked active write must close the stream")
	}
	require.Empty(t, stream.entered, "the waiting caller must not start a second write")
}

func TestSendContextChecksOnlyAfterObtainingSlot(t *testing.T) {
	ctx, closeStream := context.WithCancel(context.Background())
	defer closeStream()
	release := make(chan struct{})
	stream := blockedSendStream{ctx: ctx, entered: make(chan struct{}, 2), release: release}
	p := NewPeer("peer", stream, closeStream)
	first := make(chan error, 1)
	go func() {
		first <- p.SendContext(ctx, &proto.EncryptedMessage{}, 5*time.Second, nil)
	}()
	select {
	case <-stream.entered:
	case <-time.After(time.Second):
		t.Fatal("the initial write did not start")
	}

	checked := make(chan struct{}, 1)
	stale := errors.New("ownership changed")
	second := make(chan error, 1)
	go func() {
		second <- p.SendContext(ctx, &proto.EncryptedMessage{}, 5*time.Second, func(context.Context) error {
			checked <- struct{}{}
			return stale
		})
	}()
	select {
	case <-checked:
		t.Fatal("the queued write was authorized before it acquired the slot")
	case <-time.After(25 * time.Millisecond):
	}
	close(release)

	select {
	case err := <-first:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("the initial write did not complete")
	}
	select {
	case err := <-second:
		require.ErrorIs(t, err, stale)
	case <-time.After(time.Second):
		t.Fatal("the queued write did not check ownership")
	}
	require.Len(t, checked, 1)
	require.Empty(t, stream.entered, "a rejected queued write must not reach the stream")
}
