// peer_observation.go|management/server/authority/peer_observation.go|rev 4.2.0
package authority

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"gorm.io/gorm"
)

// A cheap indexed candidate read rejects absent, retired, expired and
// superseded identities before planning the substantially larger live views.
// It never grants any horizon. The chosen branch still has to pass the same
// complete canonical view in a new statement snapshot.
const peerCandidateSQL = `
SELECT CASE
 WHEN EXISTS (
   SELECT FROM authority_leases l JOIN issuer_generation g ON g.stream_id=l.issuer_stream_id
     AND g.correlation=l.issuer_token AND g.subject=l.subject
   WHERE l.peer_key=$1 AND l.deadline>clock_timestamp() AND l.issued_at>l.withdrawn_at
     AND g.complete AND NOT g.retired AND g.horizon_ms>extract(epoch FROM clock_timestamp())*1000
     AND ($6='' OR EXISTS (
       SELECT FROM authority_receipts r WHERE r.peer_key=l.peer_key
         AND r.operation_id=nullif($6,'')::uuid AND r.kind=$7 AND r.outcome='committed'
         AND r.peer_id=l.peer_id AND r.subject=l.subject AND r.expected_revision+1=l.revision
         AND r.deadline=l.deadline))) THEN 1
 WHEN $6='' AND EXISTS (
   SELECT FROM authority_browser_peers b JOIN issuer_generation g USING(stream_id,correlation,subject)
   WHERE b.peer_key=$1 AND b.activated AND g.complete AND NOT g.retired
     AND g.horizon_ms>extract(epoch FROM clock_timestamp())*1000
     AND NOT EXISTS(SELECT FROM authority_leases l WHERE l.peer_key=b.peer_key)) THEN 2
 ELSE 0 END
WHERE EXISTS(SELECT FROM authority_site a CROSS JOIN authority_deployment d
 WHERE a.tenant=$2 AND a.issuer=$3 AND a.version=$4 AND d.active AND d.config_digest=$5)`

// authority_live_peers is exactly the union of these mutually exclusive
// branches. Choosing one avoids planning the unrelated branch for every peer
// heartbeat. Both branches recheck the site and any original receipt, and all
// positive results still come exclusively from the canonical live views.
const liveCLIPeerSQL = `SELECT p.deadline,p.policy_deadline,a.network_serial
 FROM authority_live_cli p JOIN accounts a ON a.id=p.account_id
 WHERE p.peer_key=$1 AND EXISTS(SELECT FROM authority_site site CROSS JOIN authority_deployment d
 WHERE site.tenant=$2 AND site.issuer=$3 AND site.version=$4 AND d.active AND d.config_digest=$5)
 AND ($6='' OR EXISTS (
   SELECT FROM authority_receipts r JOIN authority_leases l USING(peer_key)
   WHERE r.peer_key=$1 AND r.operation_id=nullif($6,'')::uuid AND r.kind=$7
   AND r.outcome='committed' AND r.peer_id=l.peer_id AND r.subject=l.subject
   AND r.expected_revision+1=l.revision AND r.deadline=l.deadline))`

const liveBrowserPeerSQL = `SELECT p.deadline,p.policy_deadline,a.network_serial
 FROM authority_current_browser p JOIN accounts a ON a.id=p.account_id
 WHERE p.peer_key=$1 AND p.activated AND $6='' AND $7=''
 AND EXISTS(SELECT FROM authority_site site CROSS JOIN authority_deployment d
 WHERE site.tenant=$2 AND site.issuer=$3 AND site.version=$4 AND d.active AND d.config_digest=$5)`

// This second observation cannot grant, even if the live projection recovered
// after the first statement. A pending scope means retryable unavailability
// only for the exactly bound candidate with no known terminal evidence.
const observationScopeSQL = `WITH site AS MATERIALIZED (
 SELECT d.* FROM authority_site a CROSS JOIN authority_deployment d
 WHERE a.tenant=$2 AND a.issuer=$3 AND a.version=$4
   AND d.active AND d.config_digest=$5
), receipt AS (
 SELECT l.peer_key FROM authority_receipts r JOIN authority_leases l USING(peer_key)
 WHERE r.peer_key=$1 AND r.operation_id=nullif($6,'')::uuid AND r.kind=$7
   AND r.outcome='committed' AND r.peer_id=l.peer_id AND r.subject=l.subject
   AND r.expected_revision+1=l.revision AND r.deadline=l.deadline
), candidate AS MATERIALIZED (`

const observationSubjectSQL = `), pending_scope AS MATERIALIZED (
 SELECT i.* FROM issuer_scope i JOIN site d ON
   i.deployment_id=d.deployment_id AND i.org_id=d.organization_id
 WHERE i.issuer=$3 AND NOT i.fault AND i.cursor>0
   AND ((i.audience='netbranch-cli' AND i.stream_id=d.cli_stream)
     OR (i.audience='netbranch-dashboard' AND i.stream_id=d.dashboard_stream))
   AND NOT EXISTS (SELECT FROM issuer_live_scope v WHERE v.stream_id=i.stream_id)
   AND NOT EXISTS (SELECT FROM issuer_fence f WHERE f.stream_id=i.stream_id
       AND f.scope='application' AND f.reason IN ('scope_suspended','organization_disabled'))
), reviewed_subject AS MATERIALIZED (
 SELECT q.* FROM issuer_subject q JOIN pending_scope i USING(stream_id)
 JOIN candidate c ON c.stream_id=q.stream_id AND c.subject=q.subject
 JOIN authority_bindings b ON b.subject=q.subject AND NOT b.disabled AND NOT b.conflicted
 WHERE q.complete AND q.mapped AND q.member_count BETWEEN 0 AND 64
 AND NOT EXISTS (SELECT FROM issuer_fence f WHERE f.stream_id=q.stream_id AND f.scope='subject' AND f.subject=q.subject)
 AND q.member_count=(SELECT count(*) FROM issuer_members m
    JOIN issuer_group_map g ON g.stream_id=m.stream_id AND g.account_id=b.account_id AND g.resource_id=m.resource_id
     AND g.connector_id=m.connector_id AND g.label_sha256=m.label_sha256 AND g.mapping_version=q.mapping_version
    JOIN authority_groups ag ON ag.group_id=g.group_id AND ag.account_id=g.account_id
     AND encode(sha256(convert_to(ag.label,'UTF8')),'hex')=m.label_sha256
    WHERE m.stream_id=q.stream_id AND m.subject=q.subject)
)`

const observeCLIPeerSQL = observationScopeSQL + `
 SELECT issuer_stream_id AS stream_id,subject FROM authority_leases WHERE peer_key=$1
` + observationSubjectSQL + `, known_cli AS (
 SELECT 1 FROM authority_local_peers p JOIN authority_leases l USING(peer_key)
 JOIN pending_scope i ON i.stream_id=l.issuer_stream_id AND i.audience='netbranch-cli'
 JOIN reviewed_subject q ON q.stream_id=i.stream_id AND q.subject=l.subject AND q.revision=l.issuer_revision
 JOIN issuer_generation g ON g.stream_id=i.stream_id AND g.correlation=l.issuer_token
   AND g.subject=l.subject AND g.revision=q.revision AND g.entitlement=q.digest
 WHERE p.peer_key=$1 AND p.deadline>clock_timestamp()
   AND q.complete AND g.complete AND NOT g.retired
   AND g.horizon_ms>=extract(epoch FROM p.deadline)*1000
   AND l.issuer_signer IS NOT NULL
   AND l.issuer_peer_sha256=encode(sha256(convert_to('netbranch/resource-peer','UTF8')
         || decode('00','hex') || decode(l.peer_key,'base64')),'hex')
   AND NOT EXISTS(SELECT FROM issuer_fence f WHERE f.stream_id=i.stream_id AND (
     (f.scope='subject' AND f.subject=l.subject)
     OR (f.scope='peer' AND f.subject=l.subject AND f.target=l.issuer_peer_sha256)
     OR (f.scope IN ('application','signer') AND f.reason='signer_withdrawn' AND f.target=l.issuer_signer)))
   AND ($6='' OR EXISTS(SELECT FROM receipt))
)
SELECT EXISTS(SELECT FROM known_cli) OR EXISTS(SELECT FROM (` + liveCLIPeerSQL + `) v)`

const observeBrowserPeerSQL = observationScopeSQL + `
 SELECT stream_id,subject FROM authority_browser_peers WHERE peer_key=$1
` + observationSubjectSQL + `, known_browser AS (
 SELECT 1 FROM authority_browser_peers b
 JOIN pending_scope i ON i.stream_id=b.stream_id AND i.audience='netbranch-dashboard'
 JOIN issuer_generation g ON g.stream_id=b.stream_id AND g.correlation=b.correlation AND g.subject=b.subject
 JOIN reviewed_subject q ON q.stream_id=g.stream_id AND q.subject=g.subject AND q.revision=g.revision AND q.digest=g.entitlement
 JOIN authority_bindings a ON a.subject=b.subject AND a.account_id=b.account_id
 JOIN users u ON u.id=a.user_id AND u.account_id=a.account_id
 JOIN authority_groups ag ON ag.account_id=b.account_id AND ag.label='host-admin'
 JOIN groups gr ON gr.id=ag.group_id AND gr.account_id=b.account_id AND gr.issued='jwt' AND gr.name=ag.label
 JOIN peers p ON p.id=b.peer_id AND p.key=b.peer_key AND p.user_id=u.id AND p.account_id=b.account_id
 WHERE $6='' AND b.peer_key=$1 AND b.activated
   AND g.complete AND q.complete AND NOT g.retired AND g.horizon_ms>extract(epoch FROM clock_timestamp())*1000
   AND u.id=g.subject::text AND NOT u.blocked AND NOT u.pending_approval AND NOT u.is_service_user
   AND NOT a.conflicted AND NOT a.disabled AND p.ephemeral AND p.meta_go_os='js'
   AND NOT p.peer_status_login_expired AND NOT p.peer_status_requires_approval
   AND EXISTS(SELECT FROM issuer_events e WHERE e.stream_id=g.stream_id AND e.target=g.correlation
       AND e.subject=g.subject AND e.revision=g.revision AND e.cursor<=i.cursor
       AND e.scope='generation' AND e.reason='host_granted')
   AND NOT EXISTS(SELECT FROM issuer_fence f WHERE f.stream_id=i.stream_id AND f.scope='subject' AND f.subject=b.subject)
   AND NOT EXISTS(SELECT FROM authority_leases l WHERE l.peer_key=b.peer_key)
   AND NOT EXISTS (
     SELECT FROM unnest(ARRAY['netbranch-ssh','netbranch-vnc']) kind
     WHERE (CASE kind WHEN 'netbranch-ssh' THEN b.ssh ELSE b.vnc_key IS NOT NULL END)
       AND NOT EXISTS (
         SELECT FROM authority_host_policies hp
         JOIN policies pol ON pol.account_id=hp.account_id AND pol.enabled
         JOIN policy_rules r ON r.policy_id=pol.id AND r.enabled AND r.action='accept'
           AND r.protocol=hp.protocol AND r.authorized_user=u.id
         WHERE hp.account_id=b.account_id AND hp.group_id=ag.group_id AND hp.target_id=b.target_id AND hp.protocol=kind
           AND r.source_resource::jsonb @> jsonb_build_object('ID',b.peer_id,'Type','peer')
           AND r.destination_resource::jsonb @> jsonb_build_object('ID',b.target_id,'Type','peer')
           AND (kind='netbranch-ssh' OR r.session_pub_key=b.vnc_key)
       )
   )
)
SELECT EXISTS(SELECT FROM known_browser) OR EXISTS(SELECT FROM (` + liveBrowserPeerSQL + `) v)`

type peerObservation struct {
	deadline, policy time.Time
	serial           int64
}

func (s *Store) observePeer(ctx context.Context, db gorm.ConnPool, key, operation, kind string) (peerObservation, error) {
	var observed peerObservation
	if !s.profile.Placed() || key == "" {
		return observed, ErrDenied
	}
	args := []any{key, s.tenant, s.issuer, s.Version(), s.profile.Digest, operation, kind}
	var branch int
	err := db.QueryRowContext(ctx, peerCandidateSQL, args...).Scan(&branch)
	if ctx.Err() != nil {
		return observed, ErrUnavailable
	}
	if errors.Is(err, sql.ErrNoRows) || err == nil && branch == 0 {
		return observed, ErrDenied
	}
	if err != nil || branch != 1 && branch != 2 {
		return observed, ErrUnavailable
	}
	if branch == 1 {
		observed, err = observeProjection(ctx, db, liveCLIPeerSQL, observeCLIPeerSQL, args)
	} else {
		err = withExactReadPlan(ctx, db, func(tx gorm.ConnPool) error {
			var readErr error
			observed, readErr = observeProjection(ctx, tx, liveBrowserPeerSQL, observeBrowserPeerSQL, args)
			return readErr
		})
	}
	if ctx.Err() != nil {
		return peerObservation{}, ErrUnavailable
	}
	if err != nil {
		return peerObservation{}, err
	}
	now := time.Now()
	if !observed.deadline.After(now) {
		return peerObservation{}, ErrDenied
	}
	if !observed.policy.After(now) {
		return peerObservation{}, ErrUnavailable
	}
	return observed, nil
}

// The browser projection has several intentionally nested security-barrier
// policy views. Limit the exhaustive join enumeration for this exact read,
// not the predicates and not the duration. The settings are transaction-local.
func setExactPlan(ctx context.Context, db gorm.ConnPool) error {
	if _, err := db.ExecContext(ctx, `SELECT set_config('join_collapse_limit','1',true),set_config('from_collapse_limit','1',true)`); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Read-only use: preserve any caller transaction and restore its settings
// with a savepoint. A new transaction never changes the shared pool defaults.
func withExactReadPlan(ctx context.Context, db gorm.ConnPool, read func(gorm.ConnPool) error) error {
	if _, ok := db.(gorm.TxCommitter); ok {
		if _, err := db.ExecContext(ctx, "SAVEPOINT netbranch_exact_read_plan"); err != nil {
			return ErrUnavailable
		}
		result := setExactPlan(ctx, db)
		if result == nil {
			result = read(db)
		}
		if ctx.Err() != nil {
			return ErrUnavailable
		}
		if _, err := db.ExecContext(ctx, "ROLLBACK TO SAVEPOINT netbranch_exact_read_plan"); err != nil {
			return ErrUnavailable
		}
		if _, err := db.ExecContext(ctx, "RELEASE SAVEPOINT netbranch_exact_read_plan"); err != nil {
			return ErrUnavailable
		}
		return result
	}
	// No setting is applied on a pool outside a transaction.
	var tx gorm.ConnPool
	var err error
	switch pool := db.(type) {
	case gorm.TxBeginner:
		tx, err = pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	case gorm.ConnPoolBeginner:
		tx, err = pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	default:
		return ErrUnavailable
	}
	if err != nil {
		return ErrUnavailable
	}
	done, ok := tx.(gorm.TxCommitter)
	if !ok {
		return ErrUnavailable
	}
	defer done.Rollback()
	if err := setExactPlan(ctx, tx); err != nil {
		return err
	}
	if err := read(tx); err != nil {
		return err
	}
	if err := done.Commit(); err != nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

func observeProjection(ctx context.Context, db gorm.ConnPool, liveSQL, pendingSQL string, args []any) (peerObservation, error) {
	var observed peerObservation
	err := db.QueryRowContext(ctx, liveSQL, args...).Scan(&observed.deadline, &observed.policy, &observed.serial)
	if ctx.Err() != nil {
		return peerObservation{}, ErrUnavailable
	}
	if errors.Is(err, sql.ErrNoRows) {
		var pending bool
		if db.QueryRowContext(ctx, pendingSQL, args...).Scan(&pending) != nil || ctx.Err() != nil || pending {
			return peerObservation{}, ErrUnavailable
		}
		return peerObservation{}, ErrDenied
	}
	if err != nil {
		return peerObservation{}, ErrUnavailable
	}
	return observed, nil
}
