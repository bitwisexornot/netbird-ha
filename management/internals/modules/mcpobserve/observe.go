// observe.go|management/internals/modules/mcpobserve/observe.go|rev 4.2.0
// Package mcpobserve derives small private metrics from authorized views.
package mcpobserve

import (
	"context"
	"database/sql"
	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	"time"
)

type Reader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

const peers = `SELECT COALESCE(floor(extract(epoch FROM min(v.policy_deadline)))::bigint,0),count(*)
 FROM authority_live_peers v JOIN authority_leases l USING(peer_key,account_id)
 WHERE l.subject=$1 AND l.user_id=$2 AND v.account_id=$3 AND l.issuer_stream_id=$4
 AND v.policy_deadline>clock_timestamp()
 HAVING NOT pg_is_in_recovery() AND EXISTS(
 SELECT FROM authority_bindings b WHERE b.subject=$1 AND b.user_id=$2 AND b.account_id=$3
 AND NOT b.disabled AND NOT b.conflicted)`

const unresolved = `SELECT count(*) FROM authority_receipts r
 JOIN authority_leases l USING(peer_key,subject)
 WHERE r.subject=$1 AND l.user_id=$2 AND l.account_id=$3 AND r.outcome='pending'
 HAVING NOT pg_is_in_recovery()`

// The CLI stream is the sole source for these two metrics. Head cursors
// measure backlog, never the number of actual network effects.
const stream = `SELECT issued_ms/1000, floor(extract(epoch FROM deadline))::bigint,
 acknowledged, head_cursor-acknowledged FROM issuer_scope
 WHERE stream_id=$1 AND issuer=$2 AND org_id=$3 AND deployment_id=$4
 AND audience='netbranch-cli' AND epoch >= $5 AND NOT fault AND last_ack IS NOT NULL
 AND last_ack<=clock_timestamp() AND issued_ms<=extract(epoch FROM clock_timestamp())*1000
 AND deadline>clock_timestamp() AND NOT pg_is_in_recovery()`

// Suppress multi-standby, stale, privilege-masked and unknown-lag results.
// Do not grant pg_monitor to the application to make this metric appear.
const replication = `SELECT bool_and(state='streaming' AND sync_state IN ('sync','quorum')),
 ceil(extract(epoch FROM max(replay_lag)))::bigint
 FROM pg_catalog.pg_stat_replication
 HAVING count(*)=1 AND max(reply_time) BETWEEN clock_timestamp()-interval '10 seconds' AND clock_timestamp()
 AND NOT pg_is_in_recovery()`

func Read(ctx context.Context, db Reader, p *mcptrust.Proof, d deployment.Profile, tool string) (map[string]any, int64, int64) {
	missing := func() (map[string]any, int64, int64) { return nil, 1, 0 }
	if db == nil || p == nil || p.Subject == "" || p.AccountID == "" || p.UserID == "" {
		return missing()
	}
	q, stop := context.WithTimeout(ctx, 500*time.Millisecond)
	defer stop()
	now := time.Now().Unix()
	until := now + 3
	var a, b int64
	data := make(map[string]any, 2)
	switch tool {
	case "get_peer_lease_status":
		if db.QueryRowContext(q, peers, p.Subject, p.UserID, p.AccountID, d.CLIStream).Scan(&a, &b) != nil || b < 0 || b == 0 && a != 0 || b > 0 && a <= now {
			return missing()
		}
		data["expiresAt"], data["active"] = a, b
		if b > 0 {
			until = min(until, a)
		}
	case "get_pending_operations":
		if db.QueryRowContext(q, unresolved, p.Subject, p.UserID, p.AccountID).Scan(&a) != nil || a < 0 {
			return missing()
		}
		data["pending"] = a
	case "get_issuer_sync_status", "get_withdrawal_status":
		var issued, expires int64
		if db.QueryRowContext(q, stream, d.CLIStream, d.Issuer, d.OrganizationID, d.DeploymentID, d.MinimumEpoch).Scan(&issued, &expires, &a, &b) != nil || a < 0 || b < 0 || issued > now || issued <= now-15 {
			return missing()
		}
		data["ack"] = a
		if tool == "get_issuer_sync_status" {
			data["lagSeconds"] = now - issued
		} else {
			data["pending"] = b
		}
		until = min(until, expires, issued+15)
	case "get_database_replication_status":
		var ready bool
		if db.QueryRowContext(q, replication).Scan(&ready, &a) != nil || a < 0 {
			return missing()
		}
		data["ready"], data["lagSeconds"] = ready, a
	default:
		return nil, 0, 0
	}
	if q.Err() != nil || time.Now().Unix() >= until {
		return missing()
	}
	return data, now, until
}
