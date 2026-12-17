// ha_session_test.go|management/internals/shared/grpc/ha_session_test.go|rev 0.85.1

package grpc

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map"
	nbconfig "github.com/bitwisexornot/netbranch/management/internals/server/config"
	"github.com/bitwisexornot/netbranch/management/server/account"
	"github.com/bitwisexornot/netbranch/management/server/authority"
	nbpeer "github.com/bitwisexornot/netbranch/management/server/peer"
	"github.com/bitwisexornot/netbranch/management/server/store"
	"github.com/bitwisexornot/netbranch/shared/management/proto"
	nbstatus "github.com/bitwisexornot/netbranch/shared/management/status"
)

func TestDurableSyncOwnerCheck(t *testing.T) {
	cases := []struct {
		name  string
		state *nbpeer.PeerStatus
		err   error
		code  codes.Code
	}{
		{name: "current", state: &nbpeer.PeerStatus{SessionStartedAt: 10, Connected: true}, code: codes.OK},
		{name: "replaced", state: &nbpeer.PeerStatus{SessionStartedAt: 11, Connected: true}, code: codes.Aborted},
		{name: "disconnected", state: &nbpeer.PeerStatus{SessionStartedAt: 10}, code: codes.Aborted},
		{name: "expired login", state: &nbpeer.PeerStatus{SessionStartedAt: 10, Connected: true, LoginExpired: true}, code: codes.PermissionDenied},
		{name: "removed peer", err: nbstatus.Errorf(nbstatus.NotFound, "removed"), code: codes.PermissionDenied},
		{name: "database offline", err: errors.New("fixture database address"), code: codes.Unavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mock := gomock.NewController(t)
			db := store.NewMockStore(mock)
			am := account.NewMockManager(mock)
			am.EXPECT().GetStore().Return(db)
			db.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, "account", "peer").
				DoAndReturn(func(ctx context.Context, _ store.LockingStrength, _, _ string) (*nbpeer.Peer, error) {
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) > syncSessionCheckTimeout {
						t.Error("database ownership check did not use its operation deadline")
					}
					return &nbpeer.Peer{Status: c.state}, c.err
				})
			s := &Server{config: &nbconfig.Config{ManagementHAConfigFile: "/private/cluster"}, accountManager: am}
			check := s.syncOwnerCheck("account", "peer", 10)
			if err := check.verify(t.Context()); status.Code(err) != c.code {
				t.Fatalf("ownership check code = %v, want %v", status.Code(err), c.code)
			}
		})
	}
}

func TestDurableSyncOwnerCheckDisabled(t *testing.T) {
	s := &Server{config: &nbconfig.Config{}}
	if err := s.syncOwnerCheck("account", "peer", 10).verify(t.Context()); err != nil {
		t.Fatalf("single-node handler unexpectedly attempted an HA ownership check: %v", err)
	}
}

func TestDurableSyncSupersessionIsRetryable(t *testing.T) {
	wrapped := fmt.Errorf("sync peer metadata: %w", nbstatus.ErrPeerSyncSuperseded)
	if code := status.Code(mapError(t.Context(), wrapped)); code != codes.Aborted {
		t.Fatalf("superseded Sync code = %v, want Aborted", code)
	}
	if code := status.Code(mapError(t.Context(), nbstatus.ErrPeerAlreadyLoggedIn)); code != codes.PermissionDenied {
		t.Fatalf("login throttle code = %v, want PermissionDenied", code)
	}
}

func TestPeerUpdateGuardStopsBeforeSend(t *testing.T) {
	mock := gomock.NewController(t)
	secrets := NewMockSecretsManager(mock)
	secrets.EXPECT().GetWGKey().Return(mustGenerateKey(t), nil).Times(2)
	srv := NewMocksyncSender(mock)
	var cleaned atomic.Int32
	handler := (&PeerUpdateHandler{secretsManager: secrets, encrypter: testEncrypter{}, srv: srv,
		peerKey: mustGenerateKey(t), cleanupFunc: func() { cleaned.Add(1) }}).
		withSyncSessionCheck(func(context.Context) error {
			return status.Error(codes.Aborted, "session replaced")
		})
	for attempt := 0; attempt < 2; attempt++ {
		if err := handler.SendUpdate(t.Context(), &network_map.UpdateMessage{Update: &proto.SyncResponse{}}); status.Code(err) != codes.Aborted {
			t.Fatalf("superseded stream was not stopped: %v", err)
		}
	}
	if count := cleaned.Load(); count != 1 {
		t.Fatalf("stream cleanup count = %d, want one", count)
	}
}

func TestPeerUpdateGuardClosesIdleStream(t *testing.T) {
	mock := gomock.NewController(t)
	srv := NewMocksyncSender(mock)
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Second)
	defer cancel()
	srv.EXPECT().Context().Return(ctx).AnyTimes()
	var cleaned atomic.Int32
	handler := (&PeerUpdateHandler{
		srv: srv, cleanupFunc: func() { cleaned.Add(1) },
		debouncer: NewUpdateDebouncer(time.Second),
	}).withSyncSessionCheck(func(context.Context) error {
		return status.Error(codes.Aborted, "session replaced")
	})
	if err := handler.HandleUpdates(ctx); status.Code(err) != codes.Aborted {
		t.Fatalf("idle superseded stream stayed open: %v", err)
	}
	if count := cleaned.Load(); count != 1 {
		t.Fatalf("stream cleanup count = %d, want one", count)
	}
}

func TestPeerUpdateGuardCancelsBlockedSend(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Second)
	defer cancel()
	var checks atomic.Int32
	guard := syncSessionCheck(func(context.Context) error {
		if checks.Add(1) == 1 {
			return nil
		}
		return status.Error(codes.Aborted, "session replaced")
	})
	release := make(chan struct{})
	defer close(release)
	if err := guard.send(ctx, func() error { <-release; return nil }); status.Code(err) != codes.Aborted {
		t.Fatalf("flow-controlled superseded stream stayed open: %v", err)
	}
}

func TestAuthorityUnavailableStopsBlockedSend(t *testing.T) {
	if status.Code(mapError(t.Context(), authority.ErrUnavailable)) != codes.Unavailable ||
		status.Code(peerAuthorityError(authority.ErrUnavailable)) != codes.Unavailable ||
		status.Code(peerAuthorityError(authority.ErrDenied)) != codes.Unauthenticated ||
		status.Code(peerAuthorityError(authority.ErrStaleMap)) != codes.Aborted {
		t.Fatal("authority failure class lost")
	}
	var checks atomic.Int32
	release := make(chan struct{})
	defer close(release)
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	check := syncSessionCheck(func(context.Context) error {
		if checks.Add(1) > 1 {
			return peerAuthorityError(authority.ErrUnavailable)
		}
		return nil
	})
	var completed atomic.Bool
	err := check.send(ctx, func() error {
		<-release
		completed.Store(true)
		return nil
	})
	if status.Code(err) != codes.Unavailable || completed.Load() || checks.Load() != 2 {
		t.Fatalf("blocked send not withheld on unavailable authority: %v", err)
	}
}
