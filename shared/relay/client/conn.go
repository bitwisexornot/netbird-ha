package client

import (
	"context"
	"net"
	"os"
	"time"

	"github.com/pion/transport/v3/deadline"

	"github.com/bitwisexornot/netbranch/shared/relay/messages"
)

// Conn represent a connection to a relayed remote peer.
type Conn struct {
	readDeadline *deadline.Deadline
	dstID        messages.PeerID
	messageChan  chan Msg
	instanceURL  *RelayAddr
	ctx          context.Context
	writeFn      func(messages.PeerID, []byte) (int, error)
	closeFn      func(messages.PeerID) error
	localAddrFn  func() net.Addr
}

// Context returns a context that is cancelled when the connection is torn down,
// either by Close or by the relay client losing the server connection. The
// cancellation cause carries the reason, see ErrServerDisconnected and
// ErrPeerDisconnected.
func (c *Conn) Context() context.Context {
	return c.ctx
}

func (c *Conn) Write(p []byte) (n int, err error) {
	return c.writeFn(c.dstID, p)
}

func (c *Conn) Read(b []byte) (n int, err error) {
	expired := c.readDeadline.Done()
	select {
	case <-expired:
		return 0, os.ErrDeadlineExceeded
	default:
	}
	select {
	case <-expired:
		return 0, os.ErrDeadlineExceeded
	case m, ok := <-c.messageChan:
		if !ok {
			return 0, net.ErrClosed
		}

		n = copy(b, m.Payload)
		m.Free()
		return n, nil
	}
}

func (c *Conn) Close() error {
	return c.closeFn(c.dstID)
}

func (c *Conn) LocalAddr() net.Addr {
	return c.localAddrFn()
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.instanceURL
}

// Writes share a transport. Refuse an unsupported operation atomically
// to avoid interrupting other peers or reporting a possibly delivered timeout.
func (c *Conn) SetDeadline(time.Time) error      { return os.ErrNoDeadline }
func (c *Conn) SetWriteDeadline(time.Time) error { return os.ErrNoDeadline }

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	// Closing cancels the context first. If Set raced teardown, remove
	// any newly installed timer even after the transport has been lost.
	if c.ctx.Err() != nil {
		c.readDeadline.Set(time.Time{})
		return net.ErrClosed
	}
	return nil
}
