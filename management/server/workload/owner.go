// owner.go|management/server/workload/owner.go|rev 4.2.0
package workload

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"time"
)

// A dedicated session holds the entire deployment and stream, independent
// of the duty or serving arm. Losing this connection cannot transfer a claim
// to a replacement connection in the request pool.
type ownerLease struct {
	conn *sql.Conn
	key  string
}

func claimOwner(ctx context.Context, db *sql.DB, b Binding) (*ownerLease, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, errDenied
	}
	lease := &ownerLease{conn, domain + "/owner/" + b.Deployment + "/" + b.Stream}
	var claimed bool
	// A black-holed client may disappear without sending FIN. The two-second
	// owner heartbeat keeps a healthy session alive. Bound an abandoned
	// session before locking, preserving any shorter administrator limit.
	var idle int
	if conn.QueryRowContext(ctx, `SELECT pg_catalog.set_config('idle_session_timeout',
      (CASE WHEN setting='0' THEN 15000 ELSE least(setting::int,15000) END)::text || 'ms',false)
      FROM pg_catalog.pg_settings WHERE name='idle_session_timeout' AND unit='ms'`).Scan(new(string)) != nil ||
		conn.QueryRowContext(ctx, `SELECT setting::int FROM pg_catalog.pg_settings
       WHERE name='idle_session_timeout' AND unit='ms'`).Scan(&idle) != nil || idle < 1 || idle > 15000 ||
		conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock(hashtextextended($1,0))", lease.key).Scan(&claimed) != nil || !claimed || !lease.live(ctx) {
		lease.release()
		return nil, errDenied
	}
	return lease, nil
}

func (l *ownerLease) live(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	var ok bool
	err := l.conn.QueryRowContext(ctx, `SELECT NOT pg_is_in_recovery() AND EXISTS (
		SELECT FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory'
		AND mode='ExclusiveLock' AND granted AND objsubid=1
		AND classid::bigint=((hashtextextended($1,0)>>32)&4294967295)
		AND objid::bigint=(hashtextextended($1,0)&4294967295))`, l.key).Scan(&ok)
	return err == nil && ok
}

func (l *ownerLease) release() {
	// Release synchronously when possible so a reviewed handoff does not
	// race the backend noticing TCP close.
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	_, _ = l.conn.ExecContext(ctx, "SELECT pg_advisory_unlock(hashtextextended($1,0))", l.key)
	// Discard the physical connection even on a cancelled or ambiguous
	// acquisition. Never give another pool user a session holding a lock.
	_ = l.conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = l.conn.Close()
}

// No early machine listener even if both offline imports already exist.
// The writer checks the reciprocal pair and the committed setup receipt.
// After enrollment, reconnect is governed independently of setup expiry.
func (s *Gateway) authorizedToStart(ctx context.Context) bool {
	for _, action := range families[s.cfg.Grant.Family].Actions {
		if s.tx(ctx, func(t *sql.Tx) error {
			_, _, err := s.guard(ctx, t, action)
			return err
		}) == nil {
			return true
		}
	}
	return false
}
