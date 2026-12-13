// sql_store_ephemeral.go|management/server/store/sql_store_ephemeral.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
)

// ListEphemeralPeersDue finds bounded candidates using the database clock.
// Entries are hints. LockEphemeralPeerCleanup rechecks each one in its
// deletion transaction.
func (s *SqlStore) ListEphemeralPeersDue(ctx context.Context, idle time.Duration, afterID string, limit int) ([]*nbpeer.Peer, error) {
	var peers []*nbpeer.Peer
	err := s.dueEphemeralPeers(ctx, idle).
		Select("peers.id, peers.account_id").
		Where("peers.id > ?", afterID).
		Order("peers.id").
		Limit(limit).
		Find(&peers).Error
	if err != nil {
		return nil, fmt.Errorf("list expired ephemeral peer candidates: %w", err)
	}
	return peers, nil
}

// LockEphemeralPeerCleanup checks ownership and idle time using the database
// clock. It holds the peer and its liveness rows until the caller's deletion
// transaction finishes. A reconnect takes a key-share lock on the same peer
// before changing its connection. LastSeen writes also serialize with this
// check by taking the connection row lock.
func (s *SqlStore) LockEphemeralPeerCleanup(ctx context.Context, accountID, peerID string, idle time.Duration) (bool, error) {
	if s.tx == nil {
		return false, errors.New("ephemeral cleanup guard requires a store transaction")
	}
	tx := s.db.WithContext(ctx)
	var candidate nbpeer.Peer
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id").Where("id = ? AND account_id = ? AND ephemeral = ?", peerID, accountID, true).Take(&candidate).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lock ephemeral peer: %w", err)
	}

	var connection nbpeer.Connection
	err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("peer_id", "instance_id").Where("peer_id = ?", peerID).Take(&connection).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return false, fmt.Errorf("lock ephemeral connection: %w", err)
	}
	if connection.InstanceID != nil {
		var instance nbpeer.ManagementInstance
		err = tx.Clauses(clause.Locking{Strength: "SHARE"}).Select("id").Where("id = ?", *connection.InstanceID).Take(&instance).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return false, fmt.Errorf("lock ephemeral owner: %w", err)
		}
	}

	var selected nbpeer.Peer
	err = s.dueEphemeralPeers(ctx, idle).
		Select("peers.id").
		Where("peers.id = ? AND peers.account_id = ?", peerID, accountID).
		Take(&selected).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check ephemeral peer inactivity: %w", err)
	}
	return true, nil
}

func (s *SqlStore) dueEphemeralPeers(ctx context.Context, idle time.Duration) *gorm.DB {
	query := s.db.WithContext(ctx).Table("peers").
		Joins("LEFT JOIN peer_connections pc ON pc.peer_id = peers.id").
		Joins("LEFT JOIN management_instances mi ON mi.id = pc.instance_id").
		Where("peers.ephemeral = ?", true)

	// A newly created, never-connected peer gets the same grace period as a
	// disconnected one. An instance heartbeat counts as LastSeen while that
	// instance still holds the peer's connection.
	if s.conn.Engine() == types.SqliteStoreEngine {
		return query.
			Where("julianday(COALESCE(pc.last_seen, peers.created_at)) <= julianday('now') - ?", idle.Hours()/24).
			Where("mi.last_seen IS NULL OR julianday(mi.last_seen) <= julianday('now') - ?", max(idle, nbpeer.InstanceStaleAfter).Hours()/24)
	}
	return query.
		Where("COALESCE(pc.last_seen, peers.created_at) <= statement_timestamp() - make_interval(secs => ?)", idle.Seconds()).
		Where("mi.last_seen IS NULL OR mi.last_seen <= statement_timestamp() - make_interval(secs => ?)", max(idle, nbpeer.InstanceStaleAfter).Seconds())
}
