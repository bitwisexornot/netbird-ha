// deadlines_test.go|shared/relay/client/deadlines_test.go|rev 4.2.0
package client

import (
	"context"
	"github.com/pion/transport/v3/deadline"
	"net"
	"os"
	"testing"
	"time"
)

func TestPeerReadDeadline(t *testing.T) {
	c := &Conn{ctx: context.Background(), messageChan: make(chan Msg), readDeadline: deadline.New()}
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { _, err := c.Read(nil); done <- err }()
	}
	for _, delay := range []time.Duration{time.Hour, 5 * time.Millisecond} {
		if err := c.SetReadDeadline(time.Now().Add(delay)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != os.ErrDeadlineExceeded {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("blocked")
		}
	}
	if c.SetDeadline(time.Now()) != os.ErrNoDeadline || c.SetWriteDeadline(time.Now()) != os.ErrNoDeadline {
		t.Fatal("shared transport deadline")
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	close(c.messageChan)
	if _, err := c.Read(nil); err != net.ErrClosed {
		t.Fatal(err)
	}
}

func TestPeerDeadlineTeardown(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	c := &Conn{ctx: ctx, messageChan: make(chan Msg), readDeadline: deadline.New()}
	cc := &connContainer{conn: c, messages: c.messageChan, ctx: ctx, cancel: cancel}
	if err := c.SetReadDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	cc.close(net.ErrClosed)
	if _, ok := c.readDeadline.Deadline(); ok {
		t.Fatal("timer retained")
	}
	if err := c.SetReadDeadline(time.Now().Add(time.Hour)); err != net.ErrClosed {
		t.Fatal(err)
	}
	if _, ok := c.readDeadline.Deadline(); ok {
		t.Fatal("timer rearmed after close")
	}
}
