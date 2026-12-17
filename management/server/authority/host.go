// host.go|management/server/authority/host.go|rev 4.2.0
package authority

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/bitwisexornot/netbranch/shared/auth"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
	"gorm.io/gorm"
	"time"
)

type browserContext struct{}
type BrowserAccess struct {
	User                          auth.UserAuth
	Target, TargetKey, SessionKey string
	SSH                           bool
}

func (a BrowserAccess) WithContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, browserContext{}, a)
}
func BrowserFromContext(ctx context.Context) (BrowserAccess, bool) {
	a, ok := ctx.Value(browserContext{}).(BrowserAccess)
	return a, ok
}

func DashboardUser(u auth.UserAuth) bool {
	return !u.IsPAT && u.AuthorityVersion == 2 && u.Audience == nbjwt.DashboardAudience &&
		u.PeerSHA256 == "" && u.MCPStopSHA256 == "" && validID(u.Subject) && u.UserId == u.Subject &&
		u.AccountId != "" && validID(u.TokenID) && u.IssuerRevision > 0 && u.SigningKeyID != "" &&
		!u.IssuedAt.After(time.Now()) && time.Since(u.IssuedAt) <= 10*time.Minute && time.Now().Before(u.ExpiresAt)
}
func generation(u auth.UserAuth) string { return fingerprint("token", u.Issuer, u.Audience, u.TokenID) }

// Bind is last in the peer creation transaction. A failed policy, stale
// generation or reused key leaves neither a peer nor a temporary grant.
func (a BrowserAccess) Bind(ctx context.Context, db *gorm.DB, id, key string) error {
	u := a.User
	if !inTransaction(db) || !DashboardUser(u) || a.Target == "" || a.TargetKey == key {
		return ErrDenied
	}
	tx := db.Statement.ConnPool
	if err := setExactPlan(ctx, tx); err != nil {
		return err
	}
	if confirmRevision(ctx, tx, u) != nil {
		return ErrDenied
	}
	r, e := tx.ExecContext(ctx, `INSERT INTO authority_browser_peers(peer_id,peer_key,account_id,subject,stream_id,correlation,target_id,ssh,vnc_key)
 SELECT $1,$2,h.account_id,h.subject,h.stream_id,h.correlation,$3,$4,nullif($5,'')
 FROM authority_host_grants h WHERE h.correlation=$6 AND h.subject=$7 AND h.account_id=$8
 AND EXISTS (SELECT FROM authority_live_cli WHERE peer_id=$3 AND account_id=$8 AND peer_key=$9)
 ON CONFLICT DO NOTHING`, id, key, a.Target, a.SSH, a.SessionKey, generation(u), u.Subject, u.AccountId, a.TargetKey)
	if !changedOne(r, e) {
		return ErrDenied
	}
	var ok bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM authority_current_browser WHERE peer_id=$1)`, id).Scan(&ok) != nil || !ok {
		return ErrDenied
	}
	return nil
}

func (s *Store) Browser(ctx context.Context, key string) (bool, error) {
	var ok bool
	e := s.db.Statement.ConnPool.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM authority_browser_peers WHERE peer_key=$1)`, key).Scan(&ok)
	if e != nil || ctx.Err() != nil {
		return false, ErrUnavailable
	}
	return ok, nil
}

// AdmitBrowser activates a pre-created row only. The first encrypted Login
// binds the ephemeral keys and every reconnect proves the same generation.
func (s *Store) AdmitBrowser(ctx context.Context, u auth.UserAuth, key, authKey, sshKey string) error {
	if !DashboardUser(u) || !s.profile.Placed() || authKey == "" || sshKey == "" || len(sshKey) > 4096 {
		return ErrDenied
	}
	return s.transaction(ctx, func(tx gorm.ConnPool) error {
		if err := setExactPlan(ctx, tx); err != nil {
			return err
		}
		if confirmRevision(ctx, tx, u) != nil {
			return ErrDenied
		}
		var id string
		if e := tx.QueryRowContext(ctx, `SELECT b.peer_id FROM authority_current_browser b JOIN authority_browser_peers r USING(peer_id)
   WHERE b.peer_key=$1 AND b.account_id=$2 AND b.subject=$3 AND b.correlation=$4 FOR UPDATE OF r`,
			key, u.AccountId, u.Subject, generation(u)).Scan(&id); e != nil {
			return ErrDenied
		}
		if !changedOne(tx.ExecContext(ctx, `UPDATE peers SET auth_pub_key=$2,ssh_key=$3 WHERE id=$1 AND ephemeral
   AND key=$4 AND ((auth_pub_key='' AND ssh_key='') OR (auth_pub_key=$2 AND ssh_key=$3))`, id, authKey, sshKey, key)) {
			return ErrDenied
		}
		if !changedOne(tx.ExecContext(ctx, `UPDATE authority_browser_peers SET activated=true WHERE peer_id=$1`, id)) {
			return ErrDenied
		}
		return nil
	})
}

type HostRule struct {
	Protocol, Subject, Generation, SessionKey string
	Users                                     []string
}

// HostRules is evaluated by the writer at final map delivery. Generic ACLs,
// temporary rules and directory groups do not independently grant login.
func (s *Store) HostRules(ctx context.Context, key string) ([]HostRule, error) {
	var out []HostRule
	err := withExactReadPlan(ctx, s.db.Statement.ConnPool, func(tx gorm.ConnPool) error {
		rows, e := tx.QueryContext(ctx, `SELECT p.protocol,coalesce(h.user_id,''),coalesce(h.correlation,''),coalesce(b.vnc_key,''),p.machine_users
 FROM authority_host_policies p LEFT JOIN authority_host_grants h USING(account_id,group_id)
 LEFT JOIN authority_current_browser b ON b.target_id=p.target_id AND b.account_id=h.account_id AND b.correlation=h.correlation AND b.activated AND p.protocol='netbranch-vnc'
 WHERE p.target_key=$1 ORDER BY 1,2,3,4 LIMIT 4097`, key)
		if e != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item HostRule
			var raw []byte
			if rows.Scan(&item.Protocol, &item.Subject, &item.Generation, &item.SessionKey, &raw) != nil || json.Unmarshal(raw, &item.Users) != nil || len(out) >= 4096 {
				return ErrDenied
			}
			out = append(out, item)
		}
		if rows.Err() != nil || ctx.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// HostChanges publishes new and retired host capabilities independently of
// CLI leases. Comparing the complete set also catches expiry without an event.
// The durable outbox is shared with ordinary map publication.
func (s *Store) HostChanges(ctx context.Context) (map[string]string, error) {
	stale := make(map[string]string)
	// Avoid planning the complete policy and browser joins on every replica
	// every second when there is nothing to publish. Inspect the raw rows,
	// not live views: a withdrawn grant may have just disappeared from a
	// view and still require a map update or cleanup. Missing publications
	// must initialize through the normal transaction. This check never
	// grants access and never suppresses a nonempty publication.
	var pending bool
	if err := s.db.Statement.ConnPool.QueryRowContext(ctx, `SELECT
    EXISTS (SELECT FROM authority_browser_peers)
    OR EXISTS (SELECT FROM issuer_events e JOIN issuer_generation g
        ON g.stream_id=e.stream_id AND g.correlation=e.target
        WHERE e.scope='generation' AND e.reason='host_granted' AND NOT g.retired)
    OR EXISTS (SELECT FROM authority_host_publication WHERE state_sha256<>encode(sha256(''::bytea),'hex'))
    OR EXISTS (SELECT FROM authority_groups a LEFT JOIN authority_host_publication p USING(account_id)
        WHERE a.label='host-admin' AND p.account_id IS NULL)`).Scan(&pending); err != nil {
		return nil, ErrUnavailable
	}
	if !pending {
		return stale, nil
	}
	// Work from a single writer snapshot. A new benign issuance can commit
	// between publication and browser reconciliation; READ COMMITTED would
	// then see a transitional empty view and destroy unaffected peers.
	// Serialization failures leave both publications and deletions pending
	// for the next tick, which will acquire a fresh snapshot.
	err := s.transaction(ctx, func(tx gorm.ConnPool) error {
		// While acknowledging an issuance-only prefix the live Dashboard
		// view is intentionally empty. Do not mistake this short interval
		// for a mass withdrawal or reap other users' temporary peers. The
		// existing map cannot outlive its original deadline. All admission
		// paths continue to require issuer_live_scope. A fault, expiry,
		// terminal event or delayed ACK must publish the closed view.
		var issuing bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
            SELECT FROM issuer_scope s
            JOIN issuer_outbox o ON o.stream_id=s.stream_id AND o.cursor=s.cursor AND o.digest=s.digest
            JOIN issuer_events e ON e.stream_id=s.stream_id AND e.cursor=s.cursor
            WHERE s.stream_id=$1 AND s.audience='netbranch-dashboard'
            AND s.blocked AND NOT s.fault AND s.cursor=s.head_cursor AND s.digest=s.head_digest
            AND s.acknowledged>0 AND s.deadline>clock_timestamp()
            AND s.issued_ms<=extract(epoch FROM clock_timestamp())*1000
            AND s.expires_ms>extract(epoch FROM clock_timestamp())*1000
            AND s.expires_ms-s.issued_ms BETWEEN 1 AND 15000
            AND e.applied_at>clock_timestamp()-interval '3 seconds'
            AND e.scope='generation' AND e.reason IN ('issued','host_granted')
            AND ((s.cursor>s.acknowledged AND o.recorded_ms IS NULL)
                OR (s.cursor=s.acknowledged AND o.recorded_ms IS NOT NULL))
            AND NOT EXISTS(SELECT FROM issuer_events newer WHERE newer.stream_id=s.stream_id
                AND newer.cursor>s.acknowledged AND (newer.scope<>'generation'
                  OR newer.reason NOT IN ('issued','host_granted')))
            AND NOT EXISTS(SELECT FROM issuer_snapshot WHERE stream_id=s.stream_id)
        )`, s.profile.DashboardStream).Scan(&issuing); err != nil {
			return err
		}
		if issuing {
			return nil
		}
		if err := setExactPlan(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `WITH current_grants AS MATERIALIZED (
    SELECT account_id,correlation AS item FROM authority_host_grants
    UNION ALL SELECT account_id,'browser:'||peer_id FROM authority_current_browser WHERE activated
   ), checks AS (
    SELECT ag.account_id,encode(sha256(convert_to(coalesce(string_agg(g.item,',' ORDER BY g.item),''),'UTF8')),'hex') AS digest
    FROM (SELECT account_id FROM authority_groups WHERE label='host-admin'
          UNION SELECT account_id FROM authority_host_publication) ag
    LEFT JOIN current_grants g ON g.account_id=ag.account_id
    GROUP BY ag.account_id ORDER BY ag.account_id
   ), changed AS (
    INSERT INTO authority_host_publication(account_id,state_sha256) SELECT account_id,digest FROM checks
    ON CONFLICT(account_id) DO UPDATE SET state_sha256=excluded.state_sha256
    WHERE authority_host_publication.state_sha256<>excluded.state_sha256 RETURNING account_id
   ), bumped AS (
    UPDATE accounts SET network_serial=network_serial+1 WHERE id IN(SELECT account_id FROM changed)
    RETURNING id,network_serial
   ) INSERT INTO authority_notifications(account_id,revision) SELECT id,network_serial FROM bumped
   ON CONFLICT(account_id) DO UPDATE SET revision=greatest(excluded.revision,authority_notifications.revision)`); err != nil {
			return err
		}
		rows, e := tx.QueryContext(ctx, `SELECT b.peer_id,b.account_id FROM authority_browser_peers b
    WHERE NOT EXISTS(SELECT FROM authority_current_browser v WHERE v.peer_id=b.peer_id)
    ORDER BY b.peer_id LIMIT 64`)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var peer, account string
			if err := rows.Scan(&peer, &account); err != nil {
				return err
			}
			stale[peer] = account
		}
		return rows.Err()
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	return stale, err
}

// HostGrant checks the caller before any temporary peer mutation. A narrow
// grant can stand in for general peer and policy creation permissions.
func HostGrant(ctx context.Context, db *gorm.DB, u auth.UserAuth, targetID string) bool {
	if !DashboardUser(u) || db == nil {
		return false
	}
	var ok bool
	e := withExactReadPlan(ctx, db.Statement.ConnPool, func(tx gorm.ConnPool) error {
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT FROM authority_host_grants h JOIN authority_host_policies p USING(account_id,group_id)
 WHERE h.subject=$1 AND h.account_id=$2 AND h.correlation=$3 AND p.target_id=$4)`,
			u.Subject, u.AccountId, generation(u), targetID).Scan(&ok); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	return e == nil && ctx.Err() == nil && ok
}
