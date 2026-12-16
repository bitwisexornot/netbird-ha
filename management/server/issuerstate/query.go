// query.go|management/server/issuerstate/query.go|rev 4.0.0

package issuerstate

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/bitwisexornot/netbranch/shared/auth"
)

// Schema is installed once by the offline commissioning owner.
//
//go:embed schema.sql
var Schema string

type Queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type Head struct {
	StreamID, DeploymentID, OrgID, Issuer, Audience, Digest string
	Epoch, Cursor                                           int64
	Deadline                                                time.Time
}

// Current requires a contiguous, fully acknowledged live head. Inside a writer
// transaction take this lock before account, principal and peer rows. An issuer
// update and a competing authorization can then never pass each other.
func Current(ctx context.Context, db Queryer, audience string) (Head, error) {
	var h Head
	if !validAudience(audience) || db == nil {
		return h, ErrDenied
	}
	var id string
	if e := db.QueryRowContext(ctx, `SELECT stream_id FROM issuer_scope WHERE audience=$1 FOR SHARE`, audience).Scan(&id); e != nil {
		return h, ErrDenied
	}
	e := db.QueryRowContext(ctx, `SELECT stream_id,deployment_id,org_id,issuer,audience,digest,epoch,cursor,deadline
     FROM issuer_live_scope WHERE stream_id=$1 AND audience=$2`, id, audience).
		Scan(&h.StreamID, &h.DeploymentID, &h.OrgID, &h.Issuer, &h.Audience, &h.Digest, &h.Epoch, &h.Cursor, &h.Deadline)
	if e != nil || !time.Now().Before(h.Deadline) || !transport.Digest(h.Digest) || h.Digest == Zero || h.Epoch < 1 {
		return Head{}, ErrDenied
	}
	return h, nil
}

func Resource(ctx context.Context, db Queryer, audience, subject string) (Head, int64, error) {
	if !validUUID(subject) {
		return Head{}, 0, ErrDenied
	}
	h, e := Current(ctx, db, audience)
	if e != nil {
		return Head{}, 0, e
	}
	var revision int64
	e = db.QueryRowContext(ctx, `SELECT q.revision FROM issuer_live_subject q
  JOIN users u ON u.id=q.user_id AND u.account_id=q.account_id
  JOIN authority_bindings b ON b.subject=q.subject AND b.user_id=q.user_id AND NOT b.conflicted
  WHERE q.stream_id=$1 AND q.subject=$2 AND NOT u.blocked AND NOT u.pending_approval AND NOT u.is_service_user`,
		h.StreamID, subject).Scan(&revision)
	if e != nil || revision < 1 {
		return Head{}, 0, ErrDenied
	}
	return h, revision, nil
}

func CheckSubject(ctx context.Context, db Queryer, audience, subject string, revision int64) error {
	_, v, e := Resource(ctx, db, audience, subject)
	if e != nil || v != revision {
		return ErrDenied
	}
	return nil
}

func CheckPeer(ctx context.Context, db Queryer, audience, peerSHA256, subject string, revision int64) error {
	h, v, e := Resource(ctx, db, audience, subject)
	if e != nil || v != revision || !transport.Digest(peerSHA256) {
		return ErrDenied
	}
	var ok bool
	e = db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM issuer_fence WHERE stream_id=$1 AND scope='peer' AND target=$2)`, h.StreamID, peerSHA256).Scan(&ok)
	if e != nil || !ok {
		return ErrDenied
	}
	return nil
}

// CheckBearer requires independently verified claims. Authentication never
// follows from an uncorrelated issuance or the current entitlement alone.
func CheckBearer(ctx context.Context, db Queryer, u auth.UserAuth) (int64, error) {
	rev, _, e := resolve(ctx, db, u, true)
	return rev, e
}
func Groups(ctx context.Context, db Queryer, u auth.UserAuth) ([]string, error) {
	_, groups, e := resolve(ctx, db, u, true)
	return groups, e
}

// PublishedRevision performs a read-only, single-snapshot preflight. It cannot
// grant authority. CheckBearer repeats all predicates under a share lock in
// the transaction that consumes the result.
func PublishedRevision(ctx context.Context, db Queryer, u auth.UserAuth) (int64, error) {
	rev, _, err := resolve(ctx, db, u, false)
	return rev, err
}
func resolve(ctx context.Context, db Queryer, u auth.UserAuth, lock bool) (int64, []string, error) {
	if !validUUID(u.TokenID) || !validUUID(u.Subject) || u.SigningKeyID == "" || !u.ExpiresAt.After(time.Now()) {
		return 0, nil, ErrDenied
	}
	if db == nil || !validAudience(u.Audience) {
		return 0, nil, ErrDenied
	}
	// Taking the lock in a separate statement guarantees a fresh snapshot
	// after a racing import commits. Never move it into a same-snapshot CTE.
	var lockedID string
	if lock && db.QueryRowContext(ctx, `SELECT stream_id FROM issuer_scope WHERE audience=$1 FOR SHARE`, u.Audience).Scan(&lockedID) != nil {
		return 0, nil, ErrDenied
	}
	labels := u.Groups
	if u.AuthorityVersion == 2 {
		labels = u.IssuerGroups
	}
	if len(labels) > 64 {
		return 0, nil, ErrDenied
	}
	corr := transport.Hash("netbranch", "token", u.Issuer, u.Audience, u.TokenID)
	var rev, horizon int64
	var memberships []byte
	var stream, head string
	var deadline time.Time
	e := db.QueryRowContext(ctx, `SELECT s.stream_id,s.digest,s.deadline,q.revision,g.horizon_ms,COALESCE(
  (SELECT jsonb_object_agg(m.label_sha256,a.group_id) FROM issuer_members m
   JOIN issuer_group_map a ON a.stream_id=m.stream_id AND a.account_id=q.account_id
    AND a.resource_id=m.resource_id AND a.connector_id=m.connector_id
    AND a.label_sha256=m.label_sha256 AND a.mapping_version=q.mapping_version
   WHERE m.stream_id=q.stream_id AND m.subject=q.subject), '{}'::jsonb)
 FROM issuer_scope s JOIN issuer_generation g ON g.stream_id=s.stream_id
 JOIN issuer_live_subject q ON q.stream_id=g.stream_id AND q.subject=g.subject
 AND q.revision=g.revision AND q.digest=g.entitlement
 WHERE s.audience=$1 AND s.issuer=$7 AND s.epoch>0 AND g.correlation=$2 AND g.subject=$3 AND g.complete AND NOT g.retired
 AND g.horizon_ms>extract(epoch FROM clock_timestamp())*1000
 AND ($4='' OR q.account_id=$4) AND ($5='' OR q.user_id=$5)
 AND NOT EXISTS(SELECT FROM issuer_fence f WHERE f.stream_id=g.stream_id AND f.reason='signer_withdrawn' AND f.target=$6)`,
		u.Audience, corr, u.Subject, u.AccountId, u.UserId, transport.SHA256([]byte(u.SigningKeyID)), u.Issuer).Scan(&stream, &head, &deadline, &rev, &horizon, &memberships)
	if e != nil || (lock && stream != lockedID) || !transport.Digest(head) || head == Zero || rev < 1 || (u.IssuerRevision != 0 && u.IssuerRevision != rev) || horizon/1000 != u.ExpiresAt.Unix() || !time.Now().Before(deadline) {
		return 0, nil, ErrDenied
	}
	var ids map[string]string
	if json.Unmarshal(memberships, &ids) != nil || len(labels) != len(ids) {
		return 0, nil, ErrDenied
	}
	groups := make([]string, 0, len(labels))
	for _, label := range labels {
		key := transport.SHA256([]byte(label))
		gid := ids[key]
		if gid == "" {
			return 0, nil, ErrDenied
		}
		groups = append(groups, gid)
		delete(ids, key)
	}
	return rev, groups, nil
}
