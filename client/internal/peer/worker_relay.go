package peer

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	log "github.com/sirupsen/logrus"

	relayClient "github.com/bitwisexornot/netbranch/shared/relay/client"
)

type RelayConnInfo struct {
	relayedConn     *relayClient.Conn
	rosenpassPubKey []byte
	rosenpassAddr   string
}

type WorkerRelay struct {
	peerCtx      context.Context
	log          *log.Entry
	isController bool
	config       ConnConfig
	conn         *Conn
	relayManager *relayClient.Manager

	relayedConn *relayClient.Conn
	relayLock   sync.Mutex

	relaySupportedOnRemotePeer atomic.Bool
}

func NewWorkerRelay(ctx context.Context, log *log.Entry, ctrl bool, config ConnConfig, conn *Conn, relayManager *relayClient.Manager) *WorkerRelay {
	r := &WorkerRelay{
		peerCtx:      ctx,
		log:          log,
		isController: ctrl,
		config:       config,
		conn:         conn,
		relayManager: relayManager,
	}
	return r
}

func (w *WorkerRelay) OnNewOffer(remoteOfferAnswer *OfferAnswer) {
	if !w.isRelaySupported(remoteOfferAnswer) {
		w.log.Infof("Relay is not supported by remote peer")
		w.relaySupportedOnRemotePeer.Store(false)
		return
	}
	w.relaySupportedOnRemotePeer.Store(true)

	// the relayManager will return with error in case if the connection has lost with relay server
	currentRelayAddress, _, err := w.relayManager.RelayInstanceAddress()
	if err != nil {
		w.log.Errorf("failed to handle new offer: %s", err)
		return
	}

	srv, serverIP := relayForOffer(currentRelayAddress, remoteOfferAnswer,
		w.relayManager.ServerURLs(), w.isController, runtime.GOOS == "js")
	if srv == "" {
		w.log.Warn("browser relay is not a commissioned TLS destination")
		return
	}

	relayedConn, err := w.relayManager.OpenConn(w.peerCtx, srv, w.config.Key, serverIP)
	if err != nil {
		if errors.Is(err, relayClient.ErrConnAlreadyExists) {
			w.log.Debugf("handled offer by reusing existing relay connection")
			return
		}
		w.log.Errorf("failed to open connection via Relay: %s", err)
		return
	}

	w.relayLock.Lock()
	w.relayedConn = relayedConn
	w.relayLock.Unlock()

	go w.watchRelayedConn(relayedConn)

	w.log.Debugf("peer conn opened via Relay: %s", srv)
	go w.conn.onRelayConnectionIsReady(RelayConnInfo{
		relayedConn:     relayedConn,
		rosenpassPubKey: remoteOfferAnswer.RosenpassPubKey,
		rosenpassAddr:   remoteOfferAnswer.RosenpassAddr,
	})
}

func (w *WorkerRelay) RelayInstanceAddress() (string, netip.Addr, error) {
	return w.relayManager.RelayInstanceAddress()
}

func (w *WorkerRelay) IsRelayConnectionSupportedWithPeer() bool {
	return w.relaySupportedOnRemotePeer.Load() && w.RelayIsSupportedLocally()
}

func (w *WorkerRelay) RelayIsSupportedLocally() bool {
	return w.relayManager.HasRelayAddress()
}

func (w *WorkerRelay) IsTransportConnected() bool {
	return w.relayManager.Ready()
}

func (w *WorkerRelay) CloseConn() {
	w.relayLock.Lock()
	conn := w.relayedConn
	w.relayedConn = nil
	w.relayLock.Unlock()

	if conn == nil {
		return
	}

	if err := conn.Close(); err != nil {
		w.log.Warnf("failed to close relay connection: %v", err)
	}
}

func (w *WorkerRelay) isRelaySupported(answer *OfferAnswer) bool {
	if !w.relayManager.HasRelayAddress() {
		return false
	}
	return answer.RelaySrvAddress != ""
}

// relayForOffer keeps a browser on the state machine behind its own origin,
// regardless of controller election. The relay handshake supplies that instance
// address. A native counterpart may join it only via a configured TLS address
// or its existing home connection, never via a peer-supplied fallback IP.
func relayForOffer(home string, remote *OfferAnswer, configured []string, controller, browser bool) (string, netip.Addr) {
	if browser {
		return home, netip.Addr{}
	}
	if remote.BrowserRelay {
		addr := remote.RelaySrvAddress
		if !strings.HasPrefix(addr, "rels://") || (addr != home && !slices.Contains(configured, addr)) {
			return "", netip.Addr{}
		}
		return addr, netip.Addr{}
	}
	if controller {
		return home, netip.Addr{}
	}
	return remote.RelaySrvAddress, remote.RelaySrvIP
}

func (w *WorkerRelay) watchRelayedConn(relayedConn *relayClient.Conn) {
	<-relayedConn.Context().Done()

	w.conn.onRelayDisconnected(relayedConn)
}
