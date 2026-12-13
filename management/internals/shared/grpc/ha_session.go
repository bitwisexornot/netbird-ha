// ha_session.go|management/internals/shared/grpc/ha_session.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package grpc

import (
	"context"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/management/server/store"
	nbstatus "github.com/netbirdio/netbird/shared/management/status"
)

const (
	syncSessionCheckInterval = 3 * time.Second
	syncSessionCheckTimeout  = 1500 * time.Millisecond
)

type syncSessionCheck func(context.Context) error

func (check syncSessionCheck) verify(ctx context.Context) error {
	if check == nil {
		return nil
	}
	return check(ctx)
}

// send verifies ownership at the transport boundary and keeps checking when
// HTTP/2 flow control stalls the single in-flight send. Returning from the
// RPC closes its stream, which unblocks the transport writer.
func (check syncSessionCheck) send(ctx context.Context, write func() error) error {
	if check == nil {
		return write()
	}
	if err := check(ctx); err != nil {
		return err
	}
	result := make(chan error, 1)
	go func() { result <- write() }()
	ticker := time.NewTicker(syncSessionCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case err := <-result:
			return err
		case <-ctx.Done():
			return status.FromContextError(ctx.Err()).Err()
		case <-ticker.C:
			if err := check(ctx); err != nil {
				return err
			}
		}
	}
}

// syncOwnerCheck validates the exact stream generation on the Management write
// authority. A live local channel is insufficient after a remote takeover.
func (s *Server) syncOwnerCheck(accountID, peerID string, session int64) syncSessionCheck {
	if s.config == nil || s.config.ManagementHAConfigFile == "" {
		return nil
	}
	return func(parent context.Context) error {
		ctx, cancel := context.WithTimeout(parent, syncSessionCheckTimeout)
		defer cancel()
		peer, err := s.accountManager.GetStore().GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
		if err != nil {
			if reason, ok := nbstatus.FromError(err); ok && reason.Type() == nbstatus.NotFound {
				return status.Error(codes.PermissionDenied, "peer is no longer registered")
			}
			return status.Error(codes.Unavailable, "cannot verify Management stream ownership")
		}
		if peer == nil || peer.Status == nil || !peer.Status.Connected || peer.Status.SessionStartedAt != session {
			return status.Error(codes.Aborted, "Management stream ownership changed")
		}
		if peer.Status.LoginExpired {
			return status.Error(codes.PermissionDenied, "peer login expired")
		}
		return nil
	}
}
