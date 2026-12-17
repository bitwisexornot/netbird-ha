// lease.go|management/server/authority/lease.go|rev 4.0.0

package authority

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"gorm.io/gorm"

	"github.com/bitwisexornot/netbranch/shared/auth"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
)

// Claim is a durable reservation, never a session. A pending receipt is not
// permission to read a map. Its only successful transition is committed by
// the same PostgreSQL transaction that writes the corresponding peer.
type Claim struct {
	Deadline                                time.Time
	Committed                               bool
	store                                   *Store
	user                                    auth.UserAuth
	operation, token, intent, peerKey, kind string
	revision                                int64
}

type claimKey struct{}
type reconnectKey struct{}

func (c *Claim) WithContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, claimKey{}, c)
}

func FromContext(ctx context.Context) *Claim {
	c, _ := ctx.Value(claimKey{}).(*Claim)
	return c
}

func WithReconnect(ctx context.Context, s *Store) context.Context {
	return context.WithValue(ctx, reconnectKey{}, s)
}

func Reconnect(ctx context.Context) *Store {
	s, _ := ctx.Value(reconnectKey{}).(*Store)
	return s
}

func (s *Store) Begin(ctx context.Context, user auth.UserAuth, operationID, peerKey, kind string, intent []byte) (*Claim, error) {
	if !s.profile.Placed() || user.Issuer != s.issuer || user.Audience != "netbranch-cli" || !validID(operationID) || !validID(user.TokenID) ||
		peerKey == "" || (kind != "register" && kind != "extend") || len(intent) == 0 {
		return nil, ErrDenied
	}
	if s.Version() == 2 {
		digest, e := nbjwt.PeerSHA256(peerKey)
		if e != nil || digest != user.PeerSHA256 {
			return nil, ErrDenied
		}
	}
	c := &Claim{store: s, user: user, operation: operationID, peerKey: peerKey, kind: kind,
		token:    fingerprint("token", user.Issuer, user.Audience, user.TokenID),
		intent:   fingerprint("peer", s.tenant, user.AccountId, user.UserId, user.Subject, kind, peerKey, string(intent)),
		Deadline: user.ExpiresAt}
	err := s.transaction(ctx, func(tx gorm.ConnPool) error {
		p, err := c.principal(ctx, tx)
		if err != nil {
			return err
		}
		c.limit(user.IssuedAt.Add(s.maxLease))
		if p.loginLimit > 0 {
			c.limit(user.IssuedAt.Add(p.loginLimit))
		}
		if !c.Deadline.After(time.Now()) {
			return ErrDenied
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO authority_leases(peer_key,subject,user_id,account_id)
            VALUES ($1,$2,$3,$4) ON CONFLICT(peer_key) DO NOTHING`, peerKey, user.Subject, user.UserId, user.AccountId); err != nil {
			return err
		}
		owner, err := c.lockOwner(ctx, tx)
		if err != nil {
			return err
		}
		c.revision = owner.revision
		if err := c.readReceipt(ctx, tx, owner); !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if kind == "extend" && (owner.peerID == "" || !owner.deadline.After(time.Now())) {
			return ErrDenied
		}
		if user.IssuedAt.Unix() <= owner.withdrawn || user.IssuedAt.Unix() <= owner.issued {
			return ErrDenied
		}
		// A competing token, operation ID or pending reservation cannot be
		// overwritten, including across Management instances and restarts.
		r, err := tx.ExecContext(ctx, `INSERT INTO authority_receipts
            (operation_id,token_sha256,intent_sha256,kind,peer_key,subject,expected_revision,deadline)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
			operationID, c.token, c.intent, kind, peerKey, user.Subject, c.revision, c.Deadline)
		if err != nil {
			return err
		}
		n, err := r.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrDenied
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Claim) limit(t time.Time) {
	if t.Before(c.Deadline) {
		c.Deadline = t
	}
}

func (c *Claim) principal(ctx context.Context, tx gorm.ConnPool) (principal, error) {
	if !c.store.sameVersion(c.user) {
		return principal{}, ErrDenied
	}
	p, err := lockPrincipal(ctx, tx, c.user)
	if err != nil {
		return p, err
	}
	if p.tenant != c.store.tenant || !p.matches(c.user) || p.conflicted || p.enabled && !p.reconciled {
		return p, ErrDenied
	}
	return p, nil
}

type ownerState struct {
	peerID                      string
	revision, issued, withdrawn int64
	deadline                    time.Time
}

func (c *Claim) lockOwner(ctx context.Context, tx gorm.ConnPool) (ownerState, error) {
	var o ownerState
	var previous string
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(peer_id,''),revision,issued_at,withdrawn_at,COALESCE(deadline,to_timestamp(0))
        FROM authority_leases WHERE peer_key=$1 AND account_id=$2 AND user_id=$3 AND subject=$4 FOR UPDATE`,
		c.peerKey, c.user.AccountId, c.user.UserId, c.user.Subject).Scan(&previous, &o.revision, &o.issued, &o.withdrawn, &o.deadline)
	if err != nil {
		return o, lookupError(err)
	}
	var account, user string
	err = tx.QueryRowContext(ctx, `SELECT id,account_id,user_id FROM peers WHERE key=$1 FOR UPDATE`, c.peerKey).
		Scan(&o.peerID, &account, &user)
	if errors.Is(err, sql.ErrNoRows) && previous == "" && c.kind == "register" {
		return o, nil
	}
	if err != nil {
		return o, lookupError(err)
	}
	if previous != "" && previous != o.peerID || c.user.AccountId != account || c.user.UserId != user {
		return o, ErrDenied
	}
	return o, nil
}

func (c *Claim) readReceipt(ctx context.Context, tx gorm.ConnPool, owner ownerState) error {
	var token, intent, outcome, peerID string
	var expected int64
	var deadline time.Time
	err := tx.QueryRowContext(ctx, `SELECT token_sha256,intent_sha256,outcome,expected_revision,deadline,COALESCE(peer_id,'')
        FROM authority_receipts WHERE operation_id=$1 FOR UPDATE`, c.operation).
		Scan(&token, &intent, &outcome, &expected, &deadline, &peerID)
	if err != nil {
		return err
	}
	if token != c.token || intent != c.intent {
		return ErrDenied
	}
	if outcome == "pending" {
		return ErrPending
	}
	if outcome != "committed" || expected+1 != owner.revision || owner.peerID != peerID || !deadline.Equal(owner.deadline) ||
		!deadline.After(time.Now()) {
		return ErrDenied
	}
	c.Committed = true
	c.limit(deadline)
	return nil
}

// LockPeer repeats every authorization check *in* the peer transaction;
// reserving an operation does not keep locks across a connection boundary.
func (c *Claim) LockPeer(ctx context.Context, db *gorm.DB, key, kind string) error {
	if !inTransaction(db) || key != c.peerKey || kind != c.kind || c.Committed {
		return ErrDenied
	}
	tx := db.Statement.ConnPool
	p, err := c.principal(ctx, tx)
	if err != nil {
		return ErrDenied
	}
	if p.loginLimit > 0 {
		c.limit(c.user.IssuedAt.Add(p.loginLimit))
	}
	o, err := c.lockOwner(ctx, tx)
	if err != nil || o.revision != c.revision || !c.Deadline.After(time.Now()) ||
		(kind == "extend" && !o.deadline.After(time.Now())) {
		return ErrDenied
	}
	if !errors.Is(c.readReceipt(ctx, tx, o), ErrPending) {
		return ErrDenied
	}
	return nil
}

// CommitPeer must be the final write of the peer transaction. A subsequent
// transaction error rolls back the peer, lease and receipt together.
func (c *Claim) CommitPeer(ctx context.Context, db *gorm.DB, peerID, key string) error {
	if !inTransaction(db) || c.Committed || peerID == "" || key != c.peerKey {
		return ErrDenied
	}
	tx := db.Statement.ConnPool
	result, err := tx.ExecContext(ctx, `UPDATE authority_leases l SET peer_id=$1,deadline=$2,revision=revision+1,issued_at=$3,dirty=true
        WHERE l.peer_key=$4 AND l.revision=$5 AND l.subject=$6 AND l.withdrawn_at<$3 AND l.issued_at<$3
        AND (l.peer_id IS NULL OR l.peer_id=$1) AND $2>clock_timestamp()
        AND EXISTS (SELECT FROM peers p WHERE p.id=$1 AND p.key=l.peer_key AND p.account_id=l.account_id
            AND p.user_id=l.user_id AND NOT p.peer_status_login_expired)`,
		peerID, c.Deadline, c.user.IssuedAt.Unix(), key, c.revision, c.user.Subject)
	if !changedOne(result, err) {
		return ErrDenied
	}
	if c.store.Version() == 2 {
		if err := c.bindIssuer(ctx, tx); err != nil {
			return err
		}
	}
	result, err = tx.ExecContext(ctx, `UPDATE authority_receipts SET outcome='committed' ,peer_id=$1,
        resolved_at=clock_timestamp(),deadline=$2 WHERE operation_id=$3 AND outcome='pending'
        AND token_sha256=$4 AND intent_sha256=$5 AND peer_key=$6 AND subject=$7 AND expected_revision=$8
        AND deadline>clock_timestamp() AND deadline>=$2`, peerID, c.Deadline, c.operation, c.token, c.intent, key, c.user.Subject, c.revision)
	if !changedOne(result, err) {
		return ErrDenied
	}
	return nil
}

func changedOne(r sql.Result, err error) bool {
	if err != nil {
		return false
	}
	n, err := r.RowsAffected()
	return err == nil && n == 1
}

// Commit confirms the outcome after the caller's transaction. This method
// deliberately cannot convert an uncertain or interrupted operation to success.
func (c *Claim) Commit(ctx context.Context, peerID string) error {
	var deadline time.Time
	err := c.store.db.Statement.ConnPool.QueryRowContext(ctx, `SELECT r.deadline
        FROM authority_receipts r JOIN authority_leases l USING(peer_key)
        WHERE r.operation_id=$1 AND r.token_sha256=$2 AND r.intent_sha256=$3 AND r.peer_id=$4
        AND l.peer_id=r.peer_id AND l.revision=r.expected_revision+1 AND r.outcome='committed'
        AND r.deadline=l.deadline AND r.deadline>clock_timestamp()`, c.operation, c.token, c.intent, peerID).Scan(&deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	live, err := c.store.ReceiptStatus(ctx, c.peerKey, c.operation, c.kind)
	if err != nil {
		return err
	}
	c.limit(deadline)
	c.limit(live)
	c.Committed = true
	return nil
}

// ReceiptStatus answers only an authenticated peer's exact operation. A
// committed receipt can never recover a superseded, suspended or expired lease.
// Include the live lease predicate and revision fence in the same SQL snapshot.
func (s *Store) ReceiptStatus(ctx context.Context, key, operationID, kind string) (time.Time, error) {
	if key == "" || !validID(operationID) || kind != "register" && kind != "extend" {
		return time.Time{}, ErrDenied
	}
	if s.Version() != 2 {
		// Unplaced primitive fixtures use the base schema; production
		// admission uses the commissioned signed projection below.
		var deadline time.Time
		err := s.db.Statement.ConnPool.QueryRowContext(ctx, `SELECT v.deadline
 FROM authority_receipts r JOIN authority_leases l USING(peer_key)
 JOIN authority_live_peers v ON v.peer_key=l.peer_key AND v.peer_id=l.peer_id
 CROSS JOIN authority_site site
 WHERE r.peer_key=$1 AND r.operation_id=$2 AND r.kind=$3 AND r.outcome='committed'
 AND r.peer_id=l.peer_id AND r.subject=l.subject AND r.expected_revision+1=l.revision
 AND r.deadline=l.deadline AND site.tenant=$4 AND site.issuer=$5 AND site.version=$6`,
			key, operationID, kind, s.tenant, s.issuer, s.Version()).Scan(&deadline)
		return leaseResult(deadline, err)
	}
	observed, err := s.observePeer(ctx, s.db.Statement.ConnPool, key, operationID, kind)
	return observed.deadline, err
}

// Lease is a read-only, fail-closed check for a proved WireGuard identity.
// A successful reconnect never updates issued_at, last_login or deadline.
func (s *Store) Lease(ctx context.Context, key string) (time.Time, error) {
	if s.Version() != 2 {
		if !s.profile.Placed() {
			return time.Time{}, ErrDenied
		}
		var deadline time.Time
		err := s.db.Statement.ConnPool.QueryRowContext(ctx, `SELECT l.deadline
 FROM authority_live_peers l CROSS JOIN authority_site site
 WHERE l.peer_key=$1 AND site.tenant=$2 AND site.issuer=$3 AND site.version=$4`,
			key, s.tenant, s.issuer, s.Version()).Scan(&deadline)
		return leaseResult(deadline, err)
	}
	observed, err := s.observePeer(ctx, s.db.Statement.ConnPool, key, "", "")
	return observed.deadline, err
}

func leaseResult(deadline time.Time, err error) (time.Time, error) {
	if errors.Is(err, sql.ErrNoRows) || err == nil && !deadline.After(time.Now()) {
		return time.Time{}, ErrDenied
	}
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	return deadline, nil
}

func (s *Store) Withdraw(ctx context.Context, key string) error {
	return s.transaction(ctx, func(tx gorm.ConnPool) error {
		result, err := tx.ExecContext(ctx, `UPDATE authority_leases SET deadline=NULL,revision=revision+1,
            withdrawn_at=greatest(withdrawn_at,floor(extract(epoch FROM clock_timestamp()))::bigint)
            WHERE peer_key=$1 AND EXISTS(SELECT FROM authority_site WHERE tenant=$2 AND issuer=$3 AND version=$4)`,
			key, s.tenant, s.issuer, s.Version())
		if !changedOne(result, err) {
			return ErrDenied
		}
		_, err = tx.ExecContext(ctx, `UPDATE authority_receipts SET outcome='withdrawn',resolved_at=clock_timestamp()
            WHERE peer_key=$1 AND outcome='pending'`, key)
		return err
	})
}

func withdrawUser(ctx context.Context, tx gorm.ConnPool, userID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE authority_leases SET deadline=NULL,revision=revision+1,
        withdrawn_at=greatest(withdrawn_at,floor(extract(epoch FROM clock_timestamp()))::bigint) WHERE user_id=$1`, userID)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE authority_receipts r SET outcome='withdrawn',resolved_at=clock_timestamp()
        FROM authority_leases l WHERE r.peer_key=l.peer_key AND l.user_id=$1 AND r.outcome='pending'`, userID)
	return err
}

// ReceiptDigests returns only the framed, one-way, operation-specific cache keys.
func (c *Claim) ReceiptDigests() (string, string) { return c.token, c.intent }
