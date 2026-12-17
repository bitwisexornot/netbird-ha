// peer_update_handler.go|management/internals/shared/grpc/peer_update_handler.go|rev 4.1.0

package grpc

import (
	"context"
	"errors"
	pb "google.golang.org/protobuf/proto"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bitwisexornot/netbranch/encryption"
	"github.com/bitwisexornot/netbranch/management/internals/controllers/network_map"
	"github.com/bitwisexornot/netbranch/management/server/telemetry"
	"github.com/bitwisexornot/netbranch/shared/management/certposture"
	"github.com/bitwisexornot/netbranch/shared/management/proto"
)

func PeerUpdateHandlerFactory(
	peerKey wgtypes.Key,
	updates chan *network_map.UpdateMessage,
	secretsManager SecretsManager,
	challenger *certposture.Challenger,
	onChallengeStamped func(),
	srv proto.ManagementService_SyncServer,
	cleanupfunc func()) *PeerUpdateHandler {
	return &PeerUpdateHandler{
		peerKey:            peerKey,
		updates:            updates,
		secretsManager:     secretsManager,
		challenger:         challenger,
		onChallengeStamped: onChallengeStamped,
		srv:                srv,
		encrypter:          encryption.DefaultEncrypter{},
		debouncer:          NewUpdateDebouncer(1000 * time.Millisecond),
		cleanupFunc:        cleanupfunc,
	}
}

// PeerUpdateHandler sends updates to the connected peer until the updates channel is closed.
// It implements a backpressure mechanism that sends the first update immediately,
// then debounces subsequent rapid updates, ensuring only the latest update is sent
// after a quiet period.
type PeerUpdateHandler struct {
	peerKey        wgtypes.Key
	updates        chan *network_map.UpdateMessage
	appMetrics     telemetry.AppMetrics
	secretsManager SecretsManager
	challenger     *certposture.Challenger
	// onChallengeStamped registers the account for renewal. Every push reaches this
	// path, including the ones a REST update on another instance broadcasts, which is
	// what lets an instance pick up an account whose peers never reconnect.
	onChallengeStamped func()
	srv                syncSender
	encrypter          encryption.Encrypter
	debouncer          Debouncer
	cleanupFunc        func()
	cleanupOnce        sync.Once
	sessionCheck       syncSessionCheck
	lease              func(context.Context, string) (time.Time, error)
	policy             func(context.Context, string, uint64) (int64, error)
	delivered          uint64
	deliveredUntil     int64
	hasMap             bool
	endpoint           *endpointSession
}

func (pu *PeerUpdateHandler) WithMetrics(appMetrics telemetry.AppMetrics) *PeerUpdateHandler {
	pu.appMetrics = appMetrics
	return pu
}

func (pu *PeerUpdateHandler) withSyncSessionCheck(check syncSessionCheck) *PeerUpdateHandler {
	pu.sessionCheck = check
	return pu
}

func (pu *PeerUpdateHandler) cleanup() {
	if pu.cleanupFunc != nil {
		pu.cleanupOnce.Do(pu.cleanupFunc)
	}
}

//go:generate go tool mockgen -source=./peer_update_handler.go -destination=./sync_sender_mock.go -package=grpc
type syncSender interface {
	Send(*proto.EncryptedMessage) error
	Context() context.Context
}

func (pu *PeerUpdateHandler) withLease(read func(context.Context, string) (time.Time, error)) *PeerUpdateHandler {
	pu.lease = read
	return pu
}

func mapRevision(m *proto.SyncResponse) (uint64, bool) {
	if m.GetNetworkMap() != nil && m.GetNetworkMapEnvelope() == nil {
		return m.NetworkMap.GetSerial(), true
	}
	if m.GetNetworkMap() == nil && m.GetNetworkMapEnvelope().GetFull() != nil {
		return m.GetNetworkMapEnvelope().GetFull().GetSerial(), true
	}
	return 0, false
}

func (pu *PeerUpdateHandler) withPolicy(s *Server, initial *proto.SyncResponse) *PeerUpdateHandler {
	if s.requiresPolicy() {
		pu.policy = s.mapHorizon
		pu.delivered, pu.hasMap = mapRevision(initial)
		pu.deliveredUntil = initial.GetPolicyExpiresAt()
	}
	return pu
}

func (pu *PeerUpdateHandler) HandleUpdates(ctx context.Context) error {
	log.WithContext(ctx).Tracef("starting to handle updates for peer %s", pu.peerKey.String())

	defer pu.debouncer.Stop()
	defer pu.cleanup()

	var heartbeat <-chan time.Time
	if pu.policy != nil {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		heartbeat = ticker.C
	}
	var reconciliation <-chan time.Time
	if pu.sessionCheck != nil {
		ticker := time.NewTicker(syncSessionCheckInterval)
		defer ticker.Stop()
		reconciliation = ticker.C
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-heartbeat:
			if err := pu.SendUpdate(ctx, &network_map.UpdateMessage{Update: &proto.SyncResponse{}}); err != nil {
				return err
			}
		case <-reconciliation:
			if err := pu.sessionCheck.verify(ctx); err != nil {
				return err
			}
		// condition when there are some updates
		// todo set the updates channel size to 1
		case update, open := <-pu.updates:
			if pu.appMetrics != nil {
				pu.appMetrics.GRPCMetrics().UpdateChannelQueueLength(len(pu.updates) + 1)
			}

			if !open {
				log.WithContext(ctx).Debugf("updates channel for peer %s was closed", pu.peerKey.String())
				return nil
			}

			log.WithContext(ctx).Tracef("received an update for peer %s", pu.peerKey.String())
			if pu.debouncer.ProcessUpdate(update) {
				// Send immediately (first update or after quiet period)
				if err := pu.SendUpdate(ctx, update); err != nil {
					log.WithContext(ctx).Debugf("error while sending an update to peer %s: %v", pu.peerKey.String(), err)
					return err
				}
			}

		// Timer expired - quiet period reached, send pending updates if any
		case <-pu.debouncer.TimerChannel():
			pendingUpdates := pu.debouncer.GetPendingUpdates()
			if len(pendingUpdates) == 0 {
				continue
			}
			log.WithContext(ctx).Debugf("sending %d debounced update(s) for peer %s", len(pendingUpdates), pu.peerKey.String())
			for _, pendingUpdate := range pendingUpdates {
				if err := pu.SendUpdate(ctx, pendingUpdate); err != nil {
					log.WithContext(ctx).Debugf("error while sending an update to peer %s: %v", pu.peerKey.String(), err)
					return err
				}
			}

		// condition when client <-> server connection has been terminated
		case <-pu.srv.Context().Done():
			// happens when connection drops, e.g. client disconnects
			log.WithContext(ctx).Debugf("stream of peer %s has been closed", pu.peerKey.String())
			return pu.srv.Context().Err()
		}
	}
}

// Keep a local pre-write decision separate from any error the transport can
// return. Only this private error proves that no bytes could have been sent.
var errSupersededBeforeWrite = errors.New("map superseded before Sync write")

func (pu *PeerUpdateHandler) SendUpdate(ctx context.Context, update *network_map.UpdateMessage) error {
	key, err := pu.secretsManager.GetWGKey()
	if err != nil {
		pu.cleanup()
		return status.Errorf(codes.Internal, "failed processing update message")
	}

	message := update.Update
	serial, hasMap := mapRevision(message)
	if pu.policy != nil {
		if !hasMap {
			if !pu.hasMap || message.GetNetworkMap() != nil || message.GetNetworkMapEnvelope() != nil {
				return deniedPeer()
			}
			serial = pu.delivered
		} else if pu.hasMap && serial < pu.delivered {
			return pu.skipSuperseded()
		}
	}
	if pu.lease != nil {
		deadline, err := pu.lease(ctx, pu.peerKey.String())
		if err != nil {
			return err
		}
		message = pb.Clone(message).(*proto.SyncResponse)
		message.SessionExpiresAt = encodeSessionExpiresAt(deadline)
		if pu.policy != nil {
			message.PolicyExpiresAt, err = pu.policy(ctx, pu.peerKey.String(), serial)
			if errors.Is(err, errStaleMap) {
				return pu.skipSuperseded()
			}
			if err != nil {
				return err
			}
		}
	}
	if err := pu.endpoint.issue(ctx, pu.peerKey.String(), message); err != nil {
		if errors.Is(err, errStaleMap) {
			return pu.skipSuperseded()
		}
		return err
	}
	if stampCertificateChallenges(message.GetChecks(), pu.challenger, pu.peerKey) && pu.onChallengeStamped != nil {
		pu.onChallengeStamped()
	}
	encryptedResp, err := pu.encrypter.EncryptMessage(pu.peerKey, key, message)
	if err != nil {
		pu.cleanup()
		return status.Errorf(codes.Internal, "failed processing update message")
	}
	err = pu.sessionCheck.send(ctx, func() error {
		if pu.policy != nil {
			current, err := pu.policy(ctx, pu.peerKey.String(), serial)
			if errors.Is(err, errStaleMap) {
				return errSupersededBeforeWrite
			}
			if err != nil {
				return err
			}
			if current < message.PolicyExpiresAt || message.PolicyExpiresAt <= time.Now().Unix() {
				return unavailablePeer()
			}
		}
		return pu.srv.Send(&proto.EncryptedMessage{
			WgPubKey: key.PublicKey().String(),
			Body:     encryptedResp,
		})
	})
	if err == errSupersededBeforeWrite {
		if pu.endpoint != nil && !pu.endpoint.disabled {
			pu.endpoint.unsent = true
		}
		return pu.skipSuperseded()
	}
	if err != nil {
		pu.cleanup()
		if _, ok := status.FromError(err); ok && pu.sessionCheck != nil {
			return err
		}
		return status.Errorf(codes.Internal, "failed sending update message")
	}
	if pu.policy != nil {
		pu.deliveredUntil = message.PolicyExpiresAt
	}
	if pu.policy != nil && hasMap {
		pu.delivered, pu.hasMap = serial, true
	}
	log.WithContext(ctx).Tracef("sent an update to peer %s", pu.peerKey.String())
	return nil
}

// The update queue can contain a newer full map when a heartbeat runs.
// A definitely unsent offer reserves its sequence for the next fresh full
// map. Never advance either delivered deadline while skipping an update.
func (pu *PeerUpdateHandler) skipSuperseded() error {
	if pu.hasMap && pu.deliveredUntil > time.Now().Unix() {
		return nil
	}
	return errStaleMap
}
