// recovery_integrity.go|management/server/issuerstate/recovery_integrity.go|rev 4.2.0
package issuerstate

import (
	"context"
	"database/sql"
)

// verifyRetainedProjection checks the locally committed structure once when a
// reader starts, while its stream advisory lock and transaction row lock are
// held and admission is blocked. A complete snapshot may have materialized
// more events than its accepted cursor, but never holes or missing effects.
// This deliberately cannot establish an independent recovery witness.
func verifyRetainedProjection(ctx context.Context, t *sql.Tx, s Scope) error {
	var ok bool
	err := t.QueryRowContext(ctx, `SELECT (SELECT count(*)=coalesce(max(cursor),0)
   AND count(*) BETWEEN s.cursor AND s.head_cursor
   AND (count(*)=s.cursor OR EXISTS(SELECT FROM issuer_snapshot h WHERE h.stream_id=s.stream_id))
   FROM issuer_events WHERE stream_id=s.stream_id)
   AND (s.cursor=0 OR EXISTS(SELECT FROM issuer_events e WHERE e.stream_id=s.stream_id AND e.cursor=s.cursor AND e.digest=s.digest))
   AND (s.cursor=0 OR EXISTS(SELECT FROM issuer_outbox b WHERE b.stream_id=s.stream_id AND b.cursor=s.cursor AND b.digest=s.digest))
   AND (s.acknowledged=0 OR EXISTS(SELECT FROM issuer_outbox b WHERE b.stream_id=s.stream_id AND b.cursor=s.acknowledged AND b.recorded_ms IS NOT NULL))
   AND NOT EXISTS(SELECT FROM issuer_outbox b LEFT JOIN issuer_events e USING(stream_id,cursor)
    WHERE b.stream_id=s.stream_id AND (e.digest IS DISTINCT FROM b.digest OR b.cursor>s.cursor OR (b.cursor<=s.acknowledged)<>(b.recorded_ms IS NOT NULL)))
   AND NOT EXISTS(SELECT FROM issuer_observed o JOIN issuer_events e USING(stream_id,cursor) WHERE e.stream_id=s.stream_id AND o.digest<>e.digest)
   AND NOT EXISTS(SELECT FROM issuer_events e WHERE e.stream_id=s.stream_id AND CASE
    WHEN e.scope='generation' THEN NOT EXISTS(SELECT FROM issuer_generation g WHERE g.stream_id=e.stream_id AND g.correlation=e.target AND g.subject=e.subject AND g.revision=e.revision
     AND CASE WHEN e.reason IN ('issued','host_granted') THEN EXISTS(SELECT FROM issuer_subject q WHERE q.stream_id=g.stream_id AND q.subject=g.subject AND (q.revision>g.revision OR (q.revision=g.revision AND q.digest=g.entitlement AND q.complete=g.complete))) ELSE g.retired END)
    WHEN e.scope='entitlement' THEN NOT EXISTS(SELECT FROM issuer_subject q WHERE q.stream_id=e.stream_id AND q.subject=e.subject AND q.revision>=e.revision)
    WHEN e.scope IN ('subject','resource') OR (e.scope='application' AND e.reason IN ('scope_suspended','organization_disabled','signer_withdrawn')) THEN NOT EXISTS (
     SELECT FROM issuer_fence f WHERE f.stream_id=e.stream_id AND f.scope=CASE WHEN e.reason='signer_withdrawn' THEN 'signer' ELSE e.scope END AND f.target=e.target AND f.subject IS NOT DISTINCT FROM e.subject AND f.reason=e.reason AND f.revision=e.revision)
    ELSE false END)
   FROM issuer_scope s WHERE s.stream_id=$1 AND s.blocked`, s.StreamID).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return ErrGap
	}
	// Peer withdrawals have two different durable effects. Administrative
	// commands require their exact immutable fence. A CLI generation tag
	// requires its exact preceding retired generation instead. The journal
	// does not retain the tag's optional group or horizon fields. Reconstruct
	// those from the predecessor and generation, then compare the full event
	// hash. A missing administrative fence cannot masquerade as a logout tag.
	// Bound working memory even when the retained journal is large.
	var after int64
	for {
		events, err := retainedPeerBatch(ctx, t, s, after)
		if err != nil {
			return err
		}
		if len(events) == 0 {
			return nil
		}
		if err = appliedEffects(ctx, t, s.StreamID, events); err != nil {
			return err
		}
		after = events[len(events)-1].Cursor
	}
}

// retainedPeerBatch closes the cursor before appliedEffects reuses the transaction.
func retainedPeerBatch(ctx context.Context, t *sql.Tx, s Scope, after int64) ([]Event, error) {
	rows, err := t.QueryContext(ctx, `SELECT e.cursor,e.event_id,e.operation_id,e.reason,e.scope,e.target,e.subject,e.revision,e.effective_ms,e.digest,
   coalesce(i.digest,''),coalesce(i.target,''),coalesce(g.horizon_ms,0)
   FROM issuer_events e LEFT JOIN issuer_events i
    ON i.stream_id=e.stream_id AND i.cursor=e.cursor-1 AND i.scope='generation' AND i.reason NOT IN ('issued','host_granted') AND i.subject=e.subject
   LEFT JOIN issuer_generation g ON g.stream_id=i.stream_id AND g.correlation=i.target AND g.subject=i.subject AND g.revision=i.revision AND g.retired
   WHERE e.stream_id=$1 AND e.scope='peer' AND e.cursor>$2
    AND NOT EXISTS(SELECT FROM issuer_fence f WHERE f.stream_id=e.stream_id AND f.scope=e.scope AND f.target=e.target AND f.subject IS NOT DISTINCT FROM e.subject AND f.reason=e.reason AND f.revision=e.revision)
   ORDER BY e.cursor LIMIT 64`, s.StreamID, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		var ev Event
		var subject, group string
		if err = rows.Scan(&ev.Cursor, &ev.ID, &ev.OperationID, &ev.Reason, &ev.Scope, &ev.Target, &subject, &ev.Revision, &ev.Effective, &ev.Digest, &ev.Previous, &group, &ev.Horizon); err != nil {
			return nil, err
		}
		ev.Subject, ev.Group = &subject, &group
		if s.Audience != "netbranch-cli" || !ev.valid(s, Checkpoint{Issued: ev.Effective}) {
			return nil, ErrGap
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}
