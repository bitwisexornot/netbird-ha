package grpc

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/mock/gomock"

	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map"
	"github.com/bitwisexornot/netbranch/management/server/account"
	nbpeer "github.com/bitwisexornot/netbranch/management/server/peer"
)

func TestCancelPeerRoutines_SessionOwnership(t *testing.T) {
	peer := &nbpeer.Peer{ID: "peer-1", Key: "peer-key"}
	streamStart := time.Unix(1700000000, 0)
	session := make(chan *network_map.UpdateMessage)

	tests := []struct {
		name          string
		session       chan *network_map.UpdateMessage
		ownsPeer      bool
		cancelRefresh bool
	}{
		{name: "owning session tears everything down", session: session, ownsPeer: true, cancelRefresh: true},
		{name: "stale session keeps the newer session's refresh", session: session, ownsPeer: false, cancelRefresh: false},
		{name: "failed sync without a channel closes the older session", session: nil, ownsPeer: true, cancelRefresh: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			accountManager := account.NewMockManager(ctrl)
			controller := network_map.NewMockController(ctrl)
			secretsManager := NewMockSecretsManager(ctrl)
			s := &Server{accountManager: accountManager, networkMapController: controller, secretsManager: secretsManager}

			accountManager.EXPECT().OnPeerDisconnected(gomock.Any(), "account-1", peer.Key, streamStart).Return(nil)
			controller.EXPECT().OnPeerDisconnected(gomock.Any(), "account-1", peer.ID, tt.session).Return(tt.ownsPeer)
			if tt.cancelRefresh {
				secretsManager.EXPECT().CancelRefresh(peer.ID)
				// The stream's challenge renewal ends with it; a stale session leaves the
				// newer one's alone.
				accountManager.EXPECT().UntrackCertificateChallenges("account-1", peer.ID, streamStart)
			}

			s.cancelPeerRoutines(context.Background(), "account-1", peer, streamStart, tt.session)
		})
	}
}

func TestCancelPeerRoutines_DrainingSkipsDisconnectWrite(t *testing.T) {
	streamStart := time.Unix(1700000000, 0)

	tests := []struct {
		name         string
		embedded     bool
		draining     bool
		wantOwnWrite bool
	}{
		{name: "regular peer while draining leaves the write to the release", draining: true},
		{name: "embedded proxy peer while draining writes its own disconnect", embedded: true, draining: true, wantOwnWrite: true},
		{name: "regular peer without draining writes its own disconnect", wantOwnWrite: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			accountManager := account.NewMockManager(ctrl)
			controller := network_map.NewMockController(ctrl)
			secretsManager := NewMockSecretsManager(ctrl)
			s := &Server{accountManager: accountManager, networkMapController: controller, secretsManager: secretsManager}

			peer := &nbpeer.Peer{ID: "peer-1", Key: "peer-key"}
			peer.ProxyMeta.Embedded = tt.embedded

			if tt.draining {
				s.StartDraining()
			}

			if tt.wantOwnWrite {
				accountManager.EXPECT().OnPeerDisconnected(gomock.Any(), "account-1", peer.Key, streamStart).Return(nil)
			}
			controller.EXPECT().OnPeerDisconnected(gomock.Any(), "account-1", peer.ID, gomock.Any()).Return(true)
			secretsManager.EXPECT().CancelRefresh(peer.ID)
			accountManager.EXPECT().UntrackCertificateChallenges("account-1", peer.ID, streamStart)

			s.cancelPeerRoutines(context.Background(), "account-1", peer, streamStart, nil)
		})
	}
}

type sessionDisconnectManager struct {
	account.Manager
	release func(context.Context, string, *nbpeer.Peer, time.Time) error
}

func (m sessionDisconnectManager) OnPeerSessionDisconnected(ctx context.Context, accountID string, peer *nbpeer.Peer, started time.Time) error {
	return m.release(ctx, accountID, peer, started)
}

func TestCancelPeerRoutines_BoundsKnownSessionDisconnect(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ctrl := gomock.NewController(t)
	base := account.NewMockManager(ctrl)
	networkMap := network_map.NewMockController(ctrl)
	secrets := NewMockSecretsManager(ctrl)
	peer := &nbpeer.Peer{ID: "known-peer", Key: "known-key"}
	start := time.Now()
	session := make(chan *network_map.UpdateMessage)
	released := false
	manager := sessionDisconnectManager{Manager: base, release: func(ctx context.Context, accountID string, p *nbpeer.Peer, started time.Time) error {
		released = true
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 5*time.Second || ctx.Err() != nil {
			t.Error("session release did not obtain a fresh bounded context")
		}
		if accountID != "account" || p != peer || started != start {
			t.Error("session release lost the stream's known identity")
		}
		return errors.New("database unavailable")
	}}
	networkMap.EXPECT().OnPeerDisconnected(gomock.Any(), "account", peer.ID, session).Return(true)
	secrets.EXPECT().CancelRefresh(peer.ID)
	base.EXPECT().UntrackCertificateChallenges("account", peer.ID, start)
	s := &Server{accountManager: manager, networkMapController: networkMap, secretsManager: secrets}
	s.cancelPeerRoutines(ctx, "account", peer, start, session)
	if !released {
		t.Error("known session release was skipped")
	}
}
