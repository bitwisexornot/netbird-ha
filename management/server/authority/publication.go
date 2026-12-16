// publication.go|management/server/authority/publication.go|rev 4.0.0

package authority

import (
	"context"
	"time"

	"github.com/bitwisexornot/netbranch/shared/auth"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
)

// AwaitPublication observes only the keyed generation and its published
// checkpoint. A portal can deliver a fresh signed JWT before its independent
// publication reaches this site. Do not start an admission transaction or
// reserve a JTI during that gap. A ready publication grants no permission.
// The caller must reverify the bearer after waiting and then perform ordinary
// admission, including the configured revision budget and all negative state.
func (s *Store) AwaitPublication(parent context.Context, u auth.UserAuth) (bool, error) {
	if s.Version() != 2 || s.profile.AdmissionWaitMS == 0 {
		return false, nil
	}
	stream := s.profile.CLIStream
	if u.Audience == nbjwt.DashboardAudience {
		stream = s.profile.DashboardStream
	} else if u.Audience != nbjwt.CLIAudience {
		return false, ErrDenied
	}
	if !s.profile.Placed() || u.Issuer != s.issuer || !validID(u.TokenID) || !validID(u.Subject) || u.IssuedAt.IsZero() || !time.Now().Before(u.ExpiresAt) {
		return false, ErrDenied
	}
	// Only freshly issued bearers can occupy a slot. A replay cannot reset
	// the timer. Older tokens proceed directly to regular verification.
	now := time.Now()
	until := u.IssuedAt.Add(15 * time.Second)
	if !now.Before(until) {
		return false, nil
	}
	if upper := now.Add(12 * time.Second); upper.Before(until) {
		until = upper
	}
	if u.ExpiresAt.Before(until) {
		until = u.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(parent, until)
	defer cancel()
	select {
	case s.publications <- struct{}{}:
		defer func() { <-s.publications }()
	default:
		return false, ErrEvidence
	}
	correlation := fingerprint("token", s.issuer, u.Audience, u.TokenID)
	waited := false
	for {
		var ready, invalid bool
		err := s.db.Statement.ConnPool.QueryRowContext(ctx, `SELECT
   g.correlation IS NOT NULL AND EXISTS (SELECT FROM issuer_live_scope live WHERE live.stream_id=s.stream_id),
   s.fault OR (g.correlation IS NOT NULL AND (g.retired OR NOT g.complete OR g.subject<>$4 OR g.horizon_ms<=extract(epoch FROM clock_timestamp())*1000))
   FROM issuer_scope s LEFT JOIN issuer_generation g ON g.stream_id=s.stream_id AND g.correlation=$2
   WHERE s.stream_id=$1 AND s.audience=$3 AND s.deployment_id=$5 AND s.org_id=$6 AND s.issuer=$7`,
			stream, correlation, u.Audience, u.Subject, s.profile.DeploymentID, s.profile.OrganizationID, s.issuer).Scan(&ready, &invalid)
		if err != nil || invalid || ctx.Err() != nil || !time.Now().Before(until) {
			return false, ErrEvidence
		}
		if ready {
			return waited, nil
		}
		waited = true
		select {
		case <-ctx.Done():
			return false, ErrEvidence
		case <-time.After(300 * time.Millisecond):
		}
	}
}
