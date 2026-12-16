// ready.go|management/tools/issuer-sync/ready.go|rev 2.1.0
//go:build unix

package main

import (
	"context"
	"database/sql"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate"
)

// ready does not acquire the stream lock or advance any receipt. The exact
// stream must be held by a live writer and fully acknowledged at query time.
func ready(ctx context.Context, db *sql.DB, s issuerstate.Scope, anchor string) error {
	var ok bool
	err := db.QueryRowContext(ctx, `WITH k AS (SELECT hashtextextended('issuerstate/2/'||$1::text,0) AS v)
 SELECT NOT pg_is_in_recovery() AND EXISTS (
 SELECT FROM public.issuer_active_reader s,k WHERE s.stream_id::text=$1 AND s.deployment_id=$2 AND s.org_id=$3
 AND s.issuer=$4 AND s.audience=$5 AND s.epoch=$6 AND s.anchor_digest=$7 AND s.deadline>clock_timestamp()+interval '250 milliseconds'
 AND EXISTS(SELECT FROM pg_locks l WHERE l.locktype='advisory' AND l.granted AND l.mode='ExclusiveLock'
 AND EXISTS(SELECT FROM pg_catalog.pg_stat_activity a WHERE a.pid=l.pid AND a.usename=session_user)
 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND l.objsubid=1
 AND l.classid::bigint=(k.v>>32)&4294967295 AND l.objid::bigint=k.v&4294967295))`, s.StreamID, s.DeploymentID, s.OrgID, s.Issuer, s.Audience, s.Epoch, anchor).Scan(&ok)
	if err != nil || !ok {
		return issuerstate.ErrUnavailable
	}
	return nil
}
