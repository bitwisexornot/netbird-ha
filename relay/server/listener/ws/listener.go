package ws

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/coder/websocket"
	log "github.com/sirupsen/logrus"

	"github.com/bitwisexornot/netbranch/relay/protocol"
	relaylistener "github.com/bitwisexornot/netbranch/relay/server/listener"
	"github.com/bitwisexornot/netbranch/shared/relay"
	"github.com/bitwisexornot/netbranch/trustedproxy"
)

const (
	Proto   protocol.Protocol = "ws"
	URLPath                   = relay.WebSocketURLPath
)

type Listener struct {
	// Address is the address to listen on.
	Address string
	// TLSConfig is the TLS configuration for the server.
	TLSConfig *tls.Config
	// TrustedProxies is the set of upstream proxies whose X-Real-Ip/X-Real-Port
	// headers are trusted. Headers from any other immediate peer are ignored.
	TrustedProxies *trustedproxy.List

	listener net.Listener
	server   *http.Server
	acceptFn func(conn relaylistener.Conn)
}

func (l *Listener) Bind() error {
	addr := l.Address
	if addr == "" {
		addr = ":http"
		if l.TLSConfig != nil {
			addr = ":https"
		}
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc(URLPath, l.onAccept)

	l.listener = listener
	l.server = &http.Server{
		Handler:           mux,
		TLSConfig:         l.TLSConfig,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Infof("WS server listening address: %s", addr)
	return nil
}

func (l *Listener) Serve(acceptFn func(conn relaylistener.Conn)) error {
	if l.listener == nil {
		return errors.New("listener is not bound")
	}

	l.acceptFn = acceptFn
	var err error
	if l.TLSConfig != nil {
		err = l.server.ServeTLS(l.listener, "", "")
	} else {
		err = l.server.Serve(l.listener)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	if closeErr := l.listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		log.Debugf("failed to close WS listener: %v", closeErr)
	}
	return err
}

func (l *Listener) Protocol() protocol.Protocol {
	return Proto
}

func (l *Listener) Shutdown(ctx context.Context) error {
	if l.listener == nil {
		return nil
	}

	log.Infof("stop WS listener")
	if err := l.server.Shutdown(ctx); err != nil {
		return fmt.Errorf("server shutdown failed: %v", err)
	}
	if err := l.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("close listener: %w", err)
	}
	log.Infof("WS listener stopped")
	return nil
}

func (l *Listener) onAccept(w http.ResponseWriter, r *http.Request) {
	rAddr, err := RemoteAddr(r, l.TrustedProxies)
	if err != nil {
		http.Error(w, "invalid remote address", http.StatusBadRequest)
		return
	}

	acceptOptions := &websocket.AcceptOptions{
		OriginPatterns: []string{"*"},
	}

	wsConn, err := websocket.Accept(w, r, acceptOptions)
	if err != nil {
		log.Errorf("failed to accept ws connection from %s: %s", rAddr, err)
		return
	}

	log.Infof("WS client connected from: %s", rAddr)

	conn := NewConn(wsConn, rAddr)
	l.acceptFn(conn)
}

// RemoteAddr returns the transport address unless a trusted, immediate peer
// supplied a single, valid forwarded IP literal and port. Both standalone and
// Combined Relay use the same rule, without resolving names from headers.
func RemoteAddr(r *http.Request, trustedProxies *trustedproxy.List) (*net.TCPAddr, error) {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return nil, errors.New("invalid Relay socket peer address")
	}
	if !trustedProxies.Contains(remote.Addr().Unmap()) {
		return net.TCPAddrFromAddrPort(remote), nil
	}
	forwardedIP := r.Header.Values("X-Real-Ip")
	forwardedPort := r.Header.Values("X-Real-Port")
	if len(forwardedIP) == 1 && len(forwardedPort) == 1 {
		forwarded, err := netip.ParseAddrPort(net.JoinHostPort(forwardedIP[0], forwardedPort[0]))
		if err == nil && forwarded.Port() != 0 && forwarded.Addr().Zone() == "" {
			remote = forwarded
		}
	}
	return net.TCPAddrFromAddrPort(remote), nil
}
