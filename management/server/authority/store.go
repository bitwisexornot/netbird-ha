// store.go|management/server/authority/store.go|rev 4.0.0

// Package authority binds verified third party assertions to reviewed local
// principals. Only the offline administrator command creates these tables.
package authority

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

var (
	ErrUnavailable     = errors.New("authority state unavailable")
	ErrDenied          = errors.New("authority admission denied")
	ErrEvidence        = fmt.Errorf("issuer evidence unavailable: %w", ErrDenied)
	ErrGroupWithdrawal = errors.New("group withdrawal requires reconciliation")
	ErrPending         = errors.New("peer admission pending reconciliation")
)

const SchemaVersion = 1

type Store struct {
	profile        deployment.Profile
	db             *gorm.DB
	tenant, issuer string
	maxLease       time.Duration
	publications   chan struct{}
}

func New(db *gorm.DB, tenant, issuer string, maxLease time.Duration) (*Store, error) {
	if db == nil || db.Name() != "postgres" || tenant == "" || issuer == "" || maxLease <= 0 || maxLease > time.Hour {
		return nil, ErrUnavailable
	}
	return &Store{db: db, tenant: tenant, issuer: issuer, maxLease: maxLease, publications: make(chan struct{}, 16)}, nil
}

func (s *Store) Ready(ctx context.Context) error {
	var ready bool
	err := s.db.Statement.ConnPool.QueryRowContext(ctx, `
        SELECT EXISTS (SELECT FROM authority_site
                       WHERE version=$1 AND tenant=$2 AND issuer=$3)
           AND EXISTS (SELECT FROM authority_bindings)
           AND NOT EXISTS (
              SELECT FROM accounts a WHERE NOT EXISTS (
                 SELECT FROM authority_bindings b JOIN users u
                   ON u.id=b.user_id AND u.account_id=b.account_id
                 WHERE b.account_id=a.id AND NOT b.disabled AND u.role='owner' AND b.approved_role=u.role
                   AND NOT u.blocked AND NOT u.pending_approval AND NOT u.is_service_user))
           AND to_regclass('authority_live_peers') IS NOT NULL
           AND to_regclass('authority_notifications') IS NOT NULL
           AND to_regclass('authority_receipts') IS NOT NULL
           AND to_regclass('authority_groups') IS NOT NULL
           AND EXISTS(SELECT FROM pg_trigger WHERE tgrelid='users'::regclass
             AND tgname='authority_user_fence' AND tgenabled IN ('O','A'))
           AND EXISTS(SELECT FROM pg_trigger WHERE tgrelid='authority_bindings'::regclass
             AND tgname='authority_binding_fence' AND tgenabled IN ('O','A'))`,
		s.Version(), s.tenant, s.issuer).Scan(&ready)
	if err != nil || !ready {
		return ErrUnavailable
	}
	return s.readyDeployment(ctx)
}

// AcceptEpoch linearizes a higher epoch at the conditional UPDATE. PostgreSQL
// rechecks the predicate after a competing writer commits. On the hot path
// equality is read-only to avoid rewriting the site row for every request.
func (s *Store) AcceptEpoch(ctx context.Context, issuer string, epoch int64, digest string) error {
	raw, err := hex.DecodeString(digest)
	if s.Version() == 2 && (epoch < s.profile.MinimumEpoch || (epoch == s.profile.MinimumEpoch && digest != s.profile.MinimumKeyset)) {
		return ErrDenied
	}
	if issuer != s.issuer || epoch <= 0 || err != nil || len(raw) != sha256.Size || strings.ToLower(digest) != digest {
		return ErrDenied
	}
	db := s.db.Statement.ConnPool
	for retry := 0; retry < 2; retry++ {
		var current int64
		var stored string
		if err := db.QueryRowContext(ctx, `SELECT jwks_epoch,jwks_sha256 FROM authority_site
            WHERE version=$1 AND tenant=$2 AND issuer=$3`, s.Version(), s.tenant, issuer).Scan(&current, &stored); err != nil {
			return ErrUnavailable
		}
		if epoch == current && digest == stored {
			return nil
		}
		if epoch <= current {
			return ErrDenied
		}
		result, err := db.ExecContext(ctx, `UPDATE authority_site SET jwks_epoch=$1,jwks_sha256=$2
            WHERE version=$3 AND tenant=$4 AND issuer=$5 AND jwks_epoch<$1`, epoch, digest, s.Version(), s.tenant, issuer)
		if err != nil {
			return ErrUnavailable
		}
		if n, err := result.RowsAffected(); err == nil && n == 1 {
			return nil
		}
	}
	return ErrUnavailable
}

func validID(id string) bool {
	u, err := uuid.Parse(id)
	return err == nil && u != uuid.Nil && u.String() == id
}

// Length framing distinguishes, for example, ("ab","c") from ("a","bc").
func fingerprint(domain string, fields ...string) string {
	h := sha256.New()
	for _, f := range append([]string{"netbranch", domain}, fields...) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func inTransaction(db *gorm.DB) bool {
	if db == nil || db.Statement == nil || db.Name() != "postgres" {
		return false
	}
	_, ok := db.Statement.ConnPool.(gorm.TxCommitter)
	return ok
}

// Storage errors can include parameter values. Never pass driver diagnostics
// from this boundary to the RPC or HTTP layer.
func (s *Store) transaction(ctx context.Context, fn func(gorm.ConnPool) error, options ...*sql.TxOptions) error {
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(tx.Statement.ConnPool)
	}, options...)
	switch err {
	case nil, ErrStaleMap, ErrDenied, ErrPending:
		return err
	default:
		return ErrUnavailable
	}
}
