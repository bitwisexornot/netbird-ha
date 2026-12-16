// current.go|management/server/authority/current.go|rev 4.0.0

package authority

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate"
	"github.com/bitwisexornot/netbranch/shared/auth"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
	"gorm.io/gorm"
)

// Enroll is called once before a Store is published to request handlers.
func (s *Store) Enroll(file string, public nbjwt.Profile) error {
	p, err := deployment.Load(file)
	if err != nil || p.Match(public) != nil || s.issuer != p.Issuer || s.tenant != p.Tenant {
		return ErrDenied
	}
	s.profile = p
	return nil
}
func (s *Store) Version() int {
	if s.profile.Version == 2 {
		return 2
	}
	return SchemaVersion
}
func (s *Store) sameVersion(u auth.UserAuth) bool {
	return u.AuthorityVersion == s.Version() || u.AuthorityVersion == 0 && s.Version() == 1
}

func (s *Store) readyDeployment(ctx context.Context) error {
	if s.Version() != 2 {
		return nil
	}
	if !s.profile.Placed() {
		return ErrUnavailable
	}
	p := s.profile
	db := s.db.Statement.ConnPool
	var ok bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM authority_deployment WHERE id AND
 deployment_id=$1 AND organization_id=$2 AND config_digest=$3 AND active)
 AND EXISTS(SELECT FROM pg_attribute WHERE attrelid='authority_leases'::regclass
    AND attname='issuer_peer_sha256' AND NOT attisdropped)
 AND to_regclass('authority_maintenance') IS NOT NULL AND to_regclass('issuer_live_sponsor') IS NOT NULL AND to_regclass('authority_tombstones') IS NOT NULL
 AND to_regclass('authority_audit') IS NOT NULL AND to_regclass('authority_audit_receipt') IS NOT NULL
 AND to_regclass('authority_audit_cursor') IS NOT NULL
 AND EXISTS(SELECT FROM pg_trigger WHERE tgrelid='authority_receipts'::regclass
    AND tgname='authority_receipt_audit' AND tgenabled IN ('O','A'))
 AND (NOT $4 OR (SELECT count(*)=2 FROM pg_catalog.pg_constraint WHERE conrelid=to_regclass('resource_dispatch')
   AND contype='c' AND convalidated AND conname IN ('decision_evidence_complete','application_evidence_complete')))
 AND (NOT $5 OR to_regclass('credential_v2.accounts') IS NOT NULL)
 AND (NOT $6 OR to_regclass('authority_endpoint_current') IS NOT NULL)`,
		p.DeploymentID, p.OrganizationID, p.Digest, p.ResourceFile != "", p.CredentialFile != "", p.EndpointPolicy == 1).Scan(&ok)
	if err != nil || !ok {
		return ErrUnavailable
	}
	if !verifyObjects(ctx, db, p.CredentialFile != "") {
		return ErrUnavailable
	}
	// Check both admitted streams in one database observation. A stale
	// Dashboard stream must not be hidden by a subsequent live CLI read.
	var count int
	var end time.Time
	err = db.QueryRowContext(ctx, `SELECT count(*), min(deadline)
    FROM issuer_live_scope
    WHERE deployment_id=$1 AND org_id=$2 AND issuer=$3 AND epoch>0 AND digest ~ '^[a-f0-9]{64}$'
      AND digest<>repeat('0',64)
      AND ((stream_id=$4 AND audience='netbranch-dashboard') OR (stream_id=$5 AND audience='netbranch-cli'))`,
		p.DeploymentID, p.OrganizationID, s.issuer, p.DashboardStream, p.CLIStream).Scan(&count, &end)
	if err != nil || count != 2 || !time.Now().Before(end) || ctx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// AwaitReady permits an in-progress reader import to finish during startup.
// Each attempt rechecks the whole site. Never extend a signed deadline or
// retry an individual customer authorization through this path.
func (s *Store) AwaitReady(parent context.Context) error {
	ctx, stop := context.WithTimeout(parent, 10*time.Second)
	defer stop()
	for {
		if err := s.Ready(ctx); err == nil && ctx.Err() == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ErrUnavailable
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func ordering(u auth.UserAuth) int64 {
	if u.AuthorityVersion == 2 {
		return u.IssuerRevision
	}
	return u.IssuedAt.Unix()
}

func confirmRevision(ctx context.Context, tx gorm.ConnPool, u auth.UserAuth) error {
	revision, err := issuerstate.CheckBearer(ctx, tx, u)
	if err != nil || revision <= 0 || revision != u.IssuerRevision || !time.Now().Before(u.ExpiresAt) {
		return ErrDenied
	}
	return nil
}

// The portal can return before the checkpoint. Never hold a transaction
// or mutate a principal while waiting for signed evidence to arrive.
func (s *Store) waitForBearer(ctx context.Context, u *auth.UserAuth) error {
	if !s.profile.Placed() {
		return ErrDenied
	}
	return waitForRevision(ctx, u, time.Duration(s.profile.AdmissionWaitMS)*time.Millisecond, func(check context.Context) (int64, error) {
		return issuerstate.PublishedRevision(check, s.db.Statement.ConnPool, *u)
	})
}

// A zero budget permits one immediate database check, with no queue retry.
// Rechecking the elapsed deadline also catches a driver returning late success.
func waitForRevision(ctx context.Context, u *auth.UserAuth, budget time.Duration, probe func(context.Context) (int64, error)) error {
	once := budget == 0
	if once {
		budget = 250 * time.Millisecond
	}
	until := time.Now().Add(budget)
	for {
		now := time.Now()
		if ctx.Err() != nil || !now.Before(until) || !now.Before(u.ExpiresAt) {
			return ErrDenied
		}
		end := now.Add(time.Second)
		if until.Before(end) {
			end = until
		}
		if u.ExpiresAt.Before(end) {
			end = u.ExpiresAt
		}
		check, cancel := context.WithDeadline(ctx, end)
		end, _ = check.Deadline()
		rev, err := probe(check)
		now = time.Now()
		valid := check.Err() == nil && now.Before(end) && now.Before(u.ExpiresAt)
		cancel()
		if valid && err == nil && rev > 0 {
			u.IssuerRevision = rev
			return nil
		}
		retry := now.Add(100 * time.Millisecond)
		if once || !retry.Before(until) || !retry.Before(u.ExpiresAt) {
			return ErrDenied
		}
		select {
		case <-ctx.Done():
			return ErrDenied
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// CheckAccess never reserves a JTI or changes group membership.
func (s *Store) CheckAccess(ctx context.Context, u auth.UserAuth) error {
	if !s.profile.Placed() || !s.sameVersion(u) || !u.ExpiresAt.After(time.Now()) {
		return ErrDenied
	}
	if s.Version() != 2 {
		return nil
	}
	check := s.Writer(u)
	return s.transaction(ctx, func(tx gorm.ConnPool) error { return check(ctx, tx) })
}

// Writer holds the reader scope and principal rows through the owner commit.
// Recheck after executing the effect, including the moving database deadline.
func (s *Store) Writer(u auth.UserAuth) func(context.Context, gorm.ConnPool) error {
	u.Groups = append([]string(nil), u.Groups...)
	u.IssuerGroups = append([]string(nil), u.IssuerGroups...)
	return func(ctx context.Context, tx gorm.ConnPool) error {
		if !s.sameVersion(u) || s.Version() != 2 || !s.profile.Placed() || !u.ExpiresAt.After(time.Now()) {
			return ErrDenied
		}
		p, err := lockPrincipal(ctx, tx, u)
		if err != nil || p.tenant != s.tenant || p.conflicted || !p.matches(u) || p.enabled && !p.reconciled || !u.ExpiresAt.After(time.Now()) {
			return ErrDenied
		}
		return nil
	}
}

func reviewedNames(ctx context.Context, tx gorm.ConnPool, u auth.UserAuth) ([]string, error) {
	ids, err := issuerstate.Groups(ctx, tx, u)
	if err != nil || len(ids) > 64 {
		return nil, ErrDenied
	}
	if len(ids) == 0 {
		return nil, nil
	}
	// Resolve and lock the entire reviewed projection in one statement.
	// Missing or repeated IDs never shorten a previously verified roster.
	rows, err := tx.QueryContext(ctx, `SELECT label FROM authority_groups WHERE account_id=$1 AND group_id=ANY($2::text[]) ORDER BY group_id FOR SHARE`, u.AccountId, ids)
	if err != nil {
		return nil, ErrDenied
	}
	defer rows.Close()
	labels := make([]string, 0, len(ids))
	for rows.Next() {
		var label string
		if err := rows.Scan(&label); err != nil {
			return nil, ErrDenied
		}
		labels = append(labels, label)
	}
	if rows.Err() != nil || len(labels) != len(ids) {
		return nil, ErrDenied
	}
	sort.Strings(labels)
	return labels, nil
}

func (c *Claim) bindIssuer(ctx context.Context, tx gorm.ConnPool) error {
	if !c.store.profile.Placed() || confirmRevision(ctx, tx, c.user) != nil || c.user.SigningKeyID == "" {
		return ErrDenied
	}
	h, err := issuerstate.Current(ctx, tx, nbjwt.CLIAudience)
	if err != nil || h.StreamID != c.store.profile.CLIStream || !h.Deadline.After(time.Now()) {
		return ErrDenied
	}
	peerDigest, err := nbjwt.PeerSHA256(c.peerKey)
	if err != nil || peerDigest != c.user.PeerSHA256 {
		return ErrDenied
	}
	r, err := tx.ExecContext(ctx, `UPDATE authority_leases SET issuer_stream_id=$1,issuer_revision=$2,
 issuer_token=$3,issuer_signer=$4,issuer_peer_sha256=$7 WHERE peer_key=$5 AND revision=$6`, h.StreamID, c.user.IssuerRevision, c.token, deployment.SHA([]byte(c.user.SigningKeyID)), c.peerKey, c.revision+1, peerDigest)
	if !changedOne(r, err) {
		return ErrDenied
	}
	// Includes target-specific withdrawals even when the bearer remains valid.
	var live bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM authority_live_peers WHERE peer_key=$1 AND policy_deadline>clock_timestamp())`, c.peerKey).Scan(&live); err != nil || !live {
		return ErrDenied
	}
	return nil
}

// PolicyHorizon is distinct from the signed grant. Refreshes on a healthy
// stream can advance this guard, but never advance the original lease.
func (s *Store) PolicyHorizon(ctx context.Context, key string) (int64, error) {
	return s.horizon(ctx, key, -1)
}

// ErrStaleMap means the lease is current but the delivered serial has been
// superseded. No deadline from this observation may authorize a stale map.
var ErrStaleMap = errors.New("network map superseded")

// MapHorizon binds a refresh on this ordered stream to the latest map
// delivered to that peer. A dropped map cannot be covered by a heartbeat.
func (s *Store) MapHorizon(ctx context.Context, key string, serial uint64) (int64, error) {
	if int64(serial) < 0 {
		return 0, ErrDenied
	}
	return s.horizon(ctx, key, int64(serial))
}

func (s *Store) horizon(ctx context.Context, key string, serial int64) (int64, error) {
	if s.Version() != 2 {
		return 0, nil
	}
	if !s.profile.Placed() {
		return 0, ErrDenied
	}
	var end time.Time
	var latest int64
	err := s.db.Statement.ConnPool.QueryRowContext(ctx, `SELECT least(p.policy_deadline,p.deadline),a.network_serial
 FROM authority_live_peers p JOIN accounts a ON a.id=p.account_id CROSS JOIN authority_deployment d WHERE p.peer_key=$1 AND d.active
 AND d.config_digest=$2 AND p.policy_deadline>clock_timestamp()`, key, s.profile.Digest).Scan(&end, &latest)
	if err != nil || end.Unix() <= time.Now().Unix() {
		return 0, ErrDenied
	}
	if serial >= 0 && serial != latest {
		return 0, ErrStaleMap
	}
	return end.Unix(), nil
}
