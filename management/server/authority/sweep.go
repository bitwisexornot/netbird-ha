// sweep.go|management/server/authority/sweep.go|rev 1.0.0

package authority

import (
	"context"

	"gorm.io/gorm"
)

const sweepPrefix = `WITH visibility AS MATERIALIZED (
              SELECT l.peer_key,l.account_id,(v.peer_id IS NOT NULL) AS visible
              FROM authority_leases l LEFT JOIN `
const sweepSuffix = ` v ON v.peer_key=l.peer_key
              WHERE (l.dirty OR l.advertised<>(v.peer_id IS NOT NULL))
                AND EXISTS (SELECT FROM authority_site WHERE tenant=$1 AND issuer=$2 AND version=$3)
            ), locked AS MATERIALIZED (
              SELECT a.id FROM accounts a WHERE a.id IN (SELECT account_id FROM visibility)
              ORDER BY a.id FOR UPDATE SKIP LOCKED
            ), changed AS (
              UPDATE authority_leases l SET advertised=v.visible,dirty=false
              FROM visibility v JOIN locked ON locked.id=v.account_id WHERE l.peer_key=v.peer_key
              RETURNING l.account_id
            ), revisions AS (
              UPDATE accounts SET network_serial=network_serial+1 WHERE id IN (SELECT account_id FROM changed)
              RETURNING id,network_serial
            ) INSERT INTO authority_notifications(account_id,revision)
              SELECT id,network_serial FROM revisions
              ON CONFLICT(account_id) DO UPDATE SET revision=excluded.revision`
const sweepBaseSQL = sweepPrefix + "authority_live_peers" + sweepSuffix
const sweepPlacedSQL = sweepPrefix + "authority_live_cli" + sweepSuffix

// Sweep publishes visibility transitions, including those driven only by
// elapsed time. The map query itself enforces the deadline immediately.
// A durable notification survives a node dying between incrementing the
// serial and scheduling the account refresh. Repeated refreshes are safe.
func (s *Store) Sweep(ctx context.Context) (map[string]int64, error) {
	result := make(map[string]int64)
	err := s.transaction(ctx, func(tx gorm.ConnPool) error {
		// Only normal leases have an advertised/dirty state. Temporary browser
		// peers are disjoint and reconciled by HostChanges, so they can never
		// match this join. Keep the simpler schema for unplaced primitive tests.
		query := sweepBaseSQL
		if s.Version() == 2 {
			query = sweepPlacedSQL
			if err := setExactPlan(ctx, tx); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, query, s.tenant, s.issuer, s.Version())
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT account_id,revision FROM authority_notifications
            WHERE EXISTS (SELECT FROM authority_site WHERE tenant=$1 AND issuer=$2 AND version=$3)`, s.tenant, s.issuer, s.Version())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var revision int64
			if err := rows.Scan(&id, &revision); err != nil {
				return err
			}
			result[id] = revision
		}
		return rows.Err()
	})
	return result, err
}

// Acknowledge can never clear a later revision from another Management node.
func (s *Store) Acknowledge(ctx context.Context, accountID string, revision int64) error {
	if _, err := s.db.Statement.ConnPool.ExecContext(ctx, `DELETE FROM authority_notifications
        WHERE account_id=$1 AND revision=$2 AND EXISTS (
             SELECT FROM authority_site WHERE tenant=$3 AND issuer=$4 AND version=$5)`,
		accountID, revision, s.tenant, s.issuer, s.Version()); err != nil {
		return ErrUnavailable
	}
	return nil
}
