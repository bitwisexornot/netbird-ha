// groups.go|management/server/authority/groups.go|rev 4.0.0

package authority

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/bitwisexornot/netbranch/shared/auth"
)

type principal struct {
	tenant, issuer, account, user string
	asserted                      int64
	snapshot, mapped              string
	conflicted, reconciled        bool
	enabled                       bool
	claim                         string
	allow, labels                 []string
	loginLimit                    time.Duration
}

func lookupError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	return err
}

// Lock order for admission, group updates and peer writes:
// account, local user, principal binding, reviewed groups, lease, peer.
func lockPrincipal(ctx context.Context, tx gorm.ConnPool, user auth.UserAuth) (principal, error) {
	var p principal
	if user.IsPAT || !validID(user.Subject) || user.Issuer == "" ||
		user.IssuedAt.After(time.Now()) || !user.ExpiresAt.After(time.Now()) {
		return p, ErrDenied
	}
	version := SchemaVersion
	if user.AuthorityVersion == 2 {
		version = 2
		if err := confirmRevision(ctx, tx, user); err != nil {
			return p, ErrDenied
		}
	}
	var allowed string
	err := tx.QueryRowContext(ctx, `SELECT s.tenant,s.issuer,a.id,b.user_id,
        COALESCE(a.settings_jwt_groups_enabled,false),
        COALESCE(a.settings_jwt_groups_claim_name,''),
        COALESCE(a.settings_jwt_allow_groups,'[]'),
        CASE WHEN a.settings_peer_login_expiration_enabled THEN a.settings_peer_login_expiration ELSE 0 END
        FROM authority_bindings b JOIN accounts a ON a.id=b.account_id CROSS JOIN authority_site s
        WHERE b.subject=$1 AND s.version=$2 AND s.issuer=$3
        FOR UPDATE OF a`, user.Subject, version, user.Issuer).
		Scan(&p.tenant, &p.issuer, &p.account, &p.user, &p.enabled, &p.claim, &allowed, &p.loginLimit)
	if err != nil {
		return p, lookupError(err)
	}
	var role string
	err = tx.QueryRowContext(ctx, `SELECT role FROM users WHERE id=$1 AND account_id=$2
        AND NOT blocked AND NOT pending_approval AND NOT is_service_user FOR UPDATE`, p.user, p.account).Scan(&role)
	if err != nil {
		return p, lookupError(err)
	}
	err = tx.QueryRowContext(ctx, `SELECT asserted_at,snapshot_sha256,mapped_sha256,conflicted,reconciled
        FROM authority_bindings WHERE subject=$1 AND account_id=$2 AND user_id=$3 AND NOT disabled AND fenced_at<$4 AND approved_role=$5 FOR UPDATE`,
		user.Subject, p.account, p.user, user.IssuedAt.Unix(), role).Scan(&p.asserted, &p.snapshot, &p.mapped, &p.conflicted, &p.reconciled)
	if err != nil {
		return p, lookupError(err)
	}
	if p.asserted > ordering(user) {
		return p, ErrDenied
	}
	if json.Unmarshal([]byte(allowed), &p.allow) != nil {
		return p, ErrDenied
	}
	if !p.enabled {
		if len(p.allow) > 0 || p.asserted > 0 {
			return p, ErrDenied
		}
		return p, nil
	}
	if p.claim != "groups" {
		return p, ErrDenied
	}
	// Unknown or renamed JWT groups and collisions with manually managed
	// groups require an offline review. Never adopt a group by display name.
	rows, err := tx.QueryContext(ctx, `SELECT g.issued, g.name,
        EXISTS(SELECT FROM authority_groups m WHERE m.account_id=g.account_id AND m.group_id=g.id AND m.label=g.name)
        FROM groups g WHERE g.account_id=$1 ORDER BY g.id FOR SHARE OF g`, p.account)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	seen := make(map[string]int)
	for rows.Next() {
		var issued, name string
		var mapped bool
		if err := rows.Scan(&issued, &name, &mapped); err != nil {
			return p, err
		}
		seen[name]++
		if (issued == "jwt") != mapped {
			return p, ErrDenied
		}
		if mapped {
			p.labels = append(p.labels, name)
		}
	}
	if err := rows.Err(); err != nil {
		return p, err
	}
	for _, name := range p.labels {
		if seen[name] != 1 {
			return p, ErrDenied
		}
	}
	for _, name := range p.allow {
		if !slices.Contains(p.labels, name) {
			return p, ErrDenied
		}
	}
	return p, nil
}

// Resolve accepts only the verifier's immutable output. Nothing supplied by
// the issuer selects an account or elevates a local role. The invitation
// mechanism is deliberately closed; only the offline owner can bind users.
func (s *Store) Resolve(ctx context.Context, user auth.UserAuth) (auth.UserAuth, error) {
	if user.Issuer != s.issuer || (user.Audience != "netbranch-cli" && user.Audience != "netbranch-dashboard") ||
		!validID(user.TokenID) || user.UserId != "" || user.AccountId != "" {
		return auth.UserAuth{}, ErrDenied
	}
	user.AuthorityVersion = s.Version()
	if user.AuthorityVersion == 2 {
		user.IssuerGroups = slices.Clone(user.Groups)
		if err := s.waitForBearer(ctx, &user); err != nil {
			return auth.UserAuth{}, ErrEvidence
		}
	}
	denied := false
	err := s.transaction(ctx, func(tx gorm.ConnPool) error {
		p, err := lockPrincipal(ctx, tx, user)
		if err != nil {
			return err
		}
		if s.tenant != p.tenant {
			return ErrDenied
		}
		user.UserId, user.AccountId = p.user, p.account
		if user.AuthorityVersion == 2 && p.enabled {
			names, err := reviewedNames(ctx, tx, user)
			if err != nil {
				return err
			}
			user.Groups = names
		}
		if !p.enabled {
			user.Groups = nil
			return nil
		}
		raw := slices.Clone(user.Groups)
		slices.Sort(raw)
		user.Groups = nil
		allowed := len(p.allow) == 0
		digest := fingerprint("directory", raw...)
		denied = len(raw) > 64 || user.AuthorityVersion != 2 && len(raw) == 64
		for i, label := range raw {
			if strings.TrimSpace(label) == "" || (i > 0 && raw[i-1] >= label) {
				denied = true
			}
			if slices.Contains(p.allow, label) {
				allowed = true
			}
			if slices.Contains(p.labels, label) {
				user.Groups = append(user.Groups, label)
			}
		}
		// Equal signed seconds have no ordering. Retain a denial even if
		// another node subsequently receives the first assertion again.
		issued := ordering(user)
		conflict := p.asserted == issued && (p.conflicted || p.snapshot != digest)
		denied = denied || conflict || !allowed
		if denied {
			user.Groups = nil
			if err := withdrawUser(ctx, tx, p.user); err != nil {
				return err
			}
		}
		mapped := fingerprint("local-groups", user.Groups...)
		_, err = tx.ExecContext(ctx, `UPDATE authority_bindings SET asserted_at=$1,snapshot_sha256=$2,
            mapped_sha256=$3,conflicted=$4,reconciled=(reconciled AND mapped_sha256=$3 AND NOT $4)
            WHERE subject=$5`, issued, digest, mapped, denied, user.Subject)
		return err
	})
	if err != nil {
		return auth.UserAuth{}, err
	}
	if denied {
		return user, ErrGroupWithdrawal
	}
	return user, nil
}

// CheckGroupFence is called *inside* the same transaction as the group
// mutation. A failed reconciliation rolls back this mark too. For a denied
// assertion only withdrawal (empty set) is permitted and no lease is usable.
func CheckGroupFence(ctx context.Context, db *gorm.DB, user auth.UserAuth) error {
	if !inTransaction(db) {
		return ErrUnavailable
	}
	tx := db.Statement.ConnPool
	p, err := lockPrincipal(ctx, tx, user)
	if err != nil || !p.enabled || !p.matches(user) || p.conflicted && len(user.Groups) > 0 {
		return ErrDenied
	}
	if _, err := tx.ExecContext(ctx, `UPDATE authority_bindings b SET reconciled=true,
        reviewed_allow_groups=a.settings_jwt_allow_groups FROM accounts a WHERE a.id=b.account_id AND b.subject=$1`, user.Subject); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (p principal) matches(user auth.UserAuth) bool {
	if p.user != user.UserId || p.account != user.AccountId || p.issuer != user.Issuer {
		return false
	}
	if !p.enabled {
		return len(user.Groups) == 0
	}
	if p.asserted != ordering(user) || p.mapped != fingerprint("local-groups", user.Groups...) {
		return false
	}
	allowed := len(p.allow) == 0
	for _, g := range user.Groups {
		if slices.Contains(p.allow, g) {
			allowed = true
		}
	}
	if !p.conflicted && !allowed {
		return false
	}
	for _, g := range user.Groups {
		if !slices.Contains(p.labels, g) {
			return false
		}
	}
	return true
}
