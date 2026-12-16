// peer_update_handler_test.go|management/internals/shared/grpc/peer_update_handler_test.go|rev 4.0.0

package grpc

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	pb "github.com/golang/protobuf/proto" //nolint
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map"
	"github.com/bitwisexornot/netbranch/shared/management/proto"
)

func TestSendPeerUpdates_FirstUpdate(t *testing.T) {
	ctrl := gomock.NewController(t)
	secretsManager := NewMockSecretsManager(ctrl)
	updateDebouncer := NewMockDebouncer(ctrl)
	syncSender := NewMocksyncSender(ctrl)

	pu := PeerUpdateHandler{
		peerKey:        mustGenerateKey(t),
		updates:        make(chan *network_map.UpdateMessage),
		secretsManager: secretsManager,
		encrypter:      testEncrypter{},
		debouncer:      updateDebouncer,
		srv:            syncSender,
		cleanupFunc:    func() {},
	}

	msg := network_map.UpdateMessage{
		Update: &proto.SyncResponse{Version: 1},
	}

	timeCh := make(chan time.Time)
	srvCtx := context.TODO()
	srvKey := mustGenerateKey(t)
	// mock a first update, should send it right away
	updateDebouncer.EXPECT().ProcessUpdate(gomock.Eq(&msg)).Return(true)
	updateDebouncer.EXPECT().TimerChannel().AnyTimes().Return(timeCh)
	syncSender.EXPECT().Context().AnyTimes().Return(srvCtx)
	secretsManager.EXPECT().GetWGKey().Return(srvKey, nil)
	syncSender.EXPECT().Send(pbMatcher{x: &proto.EncryptedMessage{WgPubKey: srvKey.PublicKey().String(), Body: mustMarshal(t, &msg)}})
	updateDebouncer.EXPECT().Stop()

	var wg sync.WaitGroup
	wg.Go(func() { pu.HandleUpdates(context.TODO()) }) //nolint:errcheck
	pu.updates <- &msg
	close(pu.updates)
	wg.Wait()
}

func TestSendPeerUpdates_TimerUpdate(t *testing.T) {
	ctrl := gomock.NewController(t)
	secretsManager := NewMockSecretsManager(ctrl)
	updateDebouncer := NewMockDebouncer(ctrl)
	syncSender := NewMocksyncSender(ctrl)

	pu := PeerUpdateHandler{
		peerKey:        mustGenerateKey(t),
		updates:        make(chan *network_map.UpdateMessage),
		secretsManager: secretsManager,
		encrypter:      testEncrypter{},
		debouncer:      updateDebouncer,
		srv:            syncSender,
		cleanupFunc:    func() {},
	}

	msg := network_map.UpdateMessage{
		Update: &proto.SyncResponse{Version: 1},
	}

	timeCh := make(chan time.Time)
	srvCtx := context.TODO()
	srvKey := mustGenerateKey(t)
	updateDebouncer.EXPECT().GetPendingUpdates().Return([]*network_map.UpdateMessage{&msg})
	updateDebouncer.EXPECT().TimerChannel().AnyTimes().Return(timeCh)
	syncSender.EXPECT().Context().AnyTimes().Return(srvCtx)
	secretsManager.EXPECT().GetWGKey().Return(srvKey, nil)
	syncSender.EXPECT().Send(pbMatcher{x: &proto.EncryptedMessage{WgPubKey: srvKey.PublicKey().String(), Body: mustMarshal(t, &msg)}})
	updateDebouncer.EXPECT().Stop()

	var wg sync.WaitGroup
	wg.Go(func() { pu.HandleUpdates(context.TODO()) }) //nolint:errcheck
	timeCh <- time.Now()
	close(pu.updates)
	wg.Wait()
}

func TestSendPeerUpdates_ServerContextDone(t *testing.T) {
	ctrl := gomock.NewController(t)
	secretsManager := NewMockSecretsManager(ctrl)
	updateDebouncer := NewMockDebouncer(ctrl)
	syncSender := NewMocksyncSender(ctrl)

	pu := PeerUpdateHandler{
		peerKey:        mustGenerateKey(t),
		updates:        make(chan *network_map.UpdateMessage),
		secretsManager: secretsManager,
		encrypter:      testEncrypter{},
		debouncer:      updateDebouncer,
		srv:            syncSender,
		cleanupFunc:    func() {},
	}

	timeCh := make(chan time.Time)
	srvCtx, cancel := context.WithCancel(context.TODO())
	updateDebouncer.EXPECT().TimerChannel().AnyTimes().Return(timeCh)
	syncSender.EXPECT().Context().AnyTimes().Return(srvCtx)
	updateDebouncer.EXPECT().Stop()

	var wg sync.WaitGroup
	wg.Go(func() { pu.HandleUpdates(context.TODO()) }) //nolint:errcheck
	cancel()
	wg.Wait()
}

func mustGenerateKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GenerateKey()
	assert.NoError(t, err)
	return k
}

func mustMarshal(t *testing.T, msg *network_map.UpdateMessage) []byte {
	t.Helper()
	r, err := pb.Marshal(msg.Update)
	assert.NoError(t, err)
	return r
}

type testEncrypter struct{}

func (testEncrypter) EncryptMessage(remotePubKey wgtypes.Key, ourPrivateKey wgtypes.Key, message pb.Message) ([]byte, error) {
	return pb.Marshal(message)
}

type pbMatcher struct {
	x pb.Message
}

func (pbm pbMatcher) Matches(x any) bool {
	msg, ok := x.(pb.Message)
	if !ok {
		return false
	}
	return pb.Equal(pbm.x, msg)
}

func (pbm pbMatcher) String() string {
	return fmt.Sprintf("is equal to %s (%T)", pbm.x, pbm.x)
}

func TestHeartbeatCannotRefreshSupersededMap(t *testing.T) {
	ctrl := gomock.NewController(t)
	secrets := NewMockSecretsManager(ctrl)
	secrets.EXPECT().GetWGKey().Times(2).Return(mustGenerateKey(t), nil)
	previous := time.Now().Add(10 * time.Second).Unix()
	pu := PeerUpdateHandler{
		peerKey:        mustGenerateKey(t),
		secretsManager: secrets, hasMap: true, delivered: 7, deliveredUntil: previous,
		lease: func(context.Context, string) (time.Time, error) { return time.Now().Add(time.Minute), nil },
		policy: func(_ context.Context, _ string, serial uint64) (int64, error) {
			if serial != 7 {
				t.Fatal("wrong serial")
			}
			return 0, errStaleMap
		},
		srv: NewMocksyncSender(ctrl),
	}
	msg := &network_map.UpdateMessage{Update: &proto.SyncResponse{}}
	if err := pu.SendUpdate(t.Context(), msg); err != nil || pu.deliveredUntil != previous || pu.delivered != 7 {
		t.Fatal("heartbeat changed map or trust horizon", err)
	}
	pu.deliveredUntil = time.Now().Unix()
	if err := pu.SendUpdate(t.Context(), msg); err != errStaleMap {
		t.Fatal("stale map retained after deadline", err)
	}
}

func TestMapSupersededBeforeWrite(t *testing.T) {
	ctrl := gomock.NewController(t)
	secrets := NewMockSecretsManager(ctrl)
	secrets.EXPECT().GetWGKey().Times(2).Return(mustGenerateKey(t), nil)
	sender := NewMocksyncSender(ctrl)
	sender.EXPECT().Send(gomock.Any()).Times(1).Return(nil)
	prior := time.Now().Add(8 * time.Second).Unix()
	checks := 0
	pu := PeerUpdateHandler{peerKey: mustGenerateKey(t), secretsManager: secrets, hasMap: true, delivered: 7, deliveredUntil: prior,
		lease: func(context.Context, string) (time.Time, error) { return time.Now().Add(time.Minute), nil },
		policy: func(context.Context, string, uint64) (int64, error) {
			checks++
			if checks == 2 {
				return 0, errStaleMap
			}
			return prior + 1, nil
		},
		sessionCheck: func(context.Context) error { return nil }, encrypter: testEncrypter{}, srv: sender,
		cleanupFunc: func() { t.Error("healthy stream closed") }}
	send := func(serial uint64) error {
		return pu.SendUpdate(t.Context(), &network_map.UpdateMessage{Update: &proto.SyncResponse{NetworkMap: &proto.NetworkMap{Serial: serial}}})
	}
	if err := send(8); err != nil || pu.delivered != 7 || pu.deliveredUntil != prior {
		t.Fatal("unsent map changed stream", err)
	}
	if err := send(9); err != nil || pu.delivered != 9 || pu.deliveredUntil != prior+1 {
		t.Fatal("new full map not delivered", err)
	}
}
