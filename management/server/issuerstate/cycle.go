// cycle.go|management/server/issuerstate/cycle.go|rev 4.2.0

package issuerstate

import (
	"context"
	"database/sql"
	"errors"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"time"
)

var errShortPage = errors.New("incomplete signed page")

func (w *worker) cycle(ctx context.Context, snapshot bool) error {
	id := w.scope.StreamID
	var pos cursor
	var fault, incomplete bool
	var cp Checkpoint
	err := w.db.QueryRowContext(ctx, `SELECT cursor,digest,head_cursor,head_digest,issued_ms,expires_ms,fault,
 EXISTS(SELECT FROM issuer_snapshot WHERE stream_id=$1)
 FROM issuer_scope WHERE stream_id=$1 AND anchor_digest=$2`, id, w.cfg.hash()).
		Scan(&pos.Cursor, &pos.Digest, &cp.Cursor, &cp.Digest, &cp.Issued, &cp.Expires, &fault, &incomplete)
	if err != nil {
		return err
	}
	if (fault || incomplete) && !snapshot {
		return ErrGap
	}
	if !cp.follows(w.previous) {
		return ErrGap
	}
	w.previous = cp
	if err = w.ack(ctx); err != nil {
		return err
	}
	if snapshot {
		if pos, err = w.restore(ctx, pos); err != nil {
			return err
		}
		if err = w.ack(ctx); err != nil {
			return err
		}
	}
	attemptedRecovery := snapshot
	for range 16 {
		p, rows, e := w.poll(ctx, pos)
		if errors.Is(e, errShortPage) {
			// Preserve the signed high-water observation, but never install a
			// truncated prefix. A failed repair stays latched across restarts.
			if attemptedRecovery {
				return ErrGap
			}
			attemptedRecovery = true
			if err = w.close(true); err != nil {
				return err
			}
			if err = w.transaction(ctx, func(t *sql.Tx) error { return remember(ctx, t, w.scope, "poll", p) }); err != nil {
				return err
			}
			if pos, err = w.restore(ctx, pos); err != nil {
				return err
			}
			if err = w.ack(ctx); err != nil {
				return err
			}
			continue
		}
		if e != nil {
			return e
		}
		if e = w.transaction(ctx, func(t *sql.Tx) error {
			if e := remember(ctx, t, w.scope, "poll", p); e != nil {
				return e
			}
			for _, ev := range rows {
				if e := apply(ctx, t, w.scope, ev); e != nil {
					return e
				}
			}
			if len(rows) > 0 {
				last := rows[len(rows)-1]
				pos = cursor{last.Cursor, last.Digest}
				return commitPrefix(ctx, t, w.scope, pos)
			}
			return nil
		}); e != nil {
			return e
		}
		if e = w.ack(ctx); e != nil {
			return e
		}
		if pos.Cursor != w.previous.Cursor {
			continue
		}
		if e = w.resolve(ctx); e != nil {
			return e
		}
		if pos.Cursor != w.previous.Cursor {
			continue
		}
		if e = w.refreshSponsors(ctx, pos); e != nil {
			return e
		}
		return w.open(ctx, pos)
	}
	return ErrUnavailable
}

func (w *worker) ack(ctx context.Context) error {
	var want acknowledgment
	e := w.db.QueryRowContext(ctx, `SELECT cursor,digest,operation_id FROM issuer_outbox
  WHERE stream_id=$1 AND recorded_ms IS NULL ORDER BY cursor LIMIT 1`, w.scope.StreamID).Scan(&want.Cursor, &want.Digest, &want.OperationID)
	if errors.Is(e, sql.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	var got receipt
	p, e := w.call(ctx, "ack", want, &got)
	if e != nil {
		return e
	}
	if want != got.acknowledgment || got.Recorded < 1 || got.Recorded >= p.cp.Expires || p.cp.Cursor < want.Cursor {
		return ErrGap
	}
	if got.Recorded > nowMS()+w.margin {
		// An otherwise identical signed receipt may arrive before our clock
		// permits acceptance. Keep the verified checkpoint monotone across the
		// retry, but do not acknowledge the outbox, renew a deadline or open
		// the stream. The next attempt must use the same operation identity.
		if err := w.transaction(ctx, func(t *sql.Tx) error {
			return remember(ctx, t, w.scope, "ack", p)
		}); err != nil {
			return err
		}
		return ErrUnavailable
	}
	return w.transaction(ctx, func(t *sql.Tx) error {
		if e := remember(ctx, t, w.scope, "ack", p); e != nil {
			return e
		}
		r, e := t.ExecContext(ctx, `UPDATE issuer_outbox SET receipt=$1,recorded_ms=$2
   WHERE stream_id=$3 AND operation_id=$4 AND recorded_ms IS NULL`, p.raw, got.Recorded, w.scope.StreamID, want.OperationID)
		if e != nil {
			return e
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return ErrGap
		}
		r, e = t.ExecContext(ctx, `UPDATE issuer_scope SET acknowledged=$2,last_ack=clock_timestamp()
   WHERE stream_id=$1 AND cursor=$2 AND digest=$3 AND acknowledged<$2`, w.scope.StreamID, want.Cursor, want.Digest)
		if e != nil {
			return e
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return ErrGap
		}
		return nil
	})
}
func (w *worker) resolve(ctx context.Context) error {
	// Historical and incomplete disclosures never block durable withdrawals.
	// Retrieve current identities only after applying the head.
	type request struct {
		Subject  string `json:"subject"`
		Revision int64  `json:"revision"`
	}
	type attempt struct {
		request
		digest string
	}
	var batch []attempt
	// Reserve a fair turn before making any network calls. Even a reader
	// restart, conflict or refusal cannot continually prefer the first page.
	e := w.transaction(ctx, func(t *sql.Tx) error {
		rows, err := t.QueryContext(ctx, `WITH pending AS (
   SELECT q.subject FROM issuer_subject q WHERE q.stream_id=$1 AND q.complete AND NOT q.mapped
   AND q.resolve_after<=statement_timestamp()
   AND EXISTS(SELECT FROM issuer_generation g WHERE g.stream_id=q.stream_id AND g.subject=q.subject
     AND g.revision=q.revision AND g.complete AND NOT g.retired AND g.horizon_ms>extract(epoch FROM clock_timestamp())*1000)
   ORDER BY q.resolve_after,q.subject LIMIT 32 FOR UPDATE
  ) UPDATE issuer_subject q SET resolve_after=statement_timestamp()+make_interval(secs=>least(30,1<<q.resolve_attempts::int)),
    resolve_attempts=least(6,q.resolve_attempts+1)
    FROM pending p WHERE q.stream_id=$1 AND q.subject=p.subject
    RETURNING q.subject,q.revision,q.digest`, w.scope.StreamID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v attempt
			if err = rows.Scan(&v.Subject, &v.Revision, &v.digest); err != nil {
				return err
			}
			batch = append(batch, v)
		}
		return rows.Err()
	})
	if e != nil {
		return e
	}
	for _, v := range batch {
		var result Entitlement
		p, e := w.call(ctx, "entitlements", v.request, &result)
		if errors.Is(e, transport.ErrConflict) || errors.Is(e, transport.ErrRefused) {
			// Consecutive refused remote calls do not otherwise touch SQL.
			// Check that this same dedicated session still owns its lifecycle
			// before the next call. This cannot renew a grant or accept a map.
			var live int
			if err := w.db.QueryRowContext(ctx, `SELECT 1`).Scan(&live); err != nil || live != 1 {
				return ErrUnavailable
			}
			continue
		}
		if e != nil {
			return e
		}
		if !result.valid(w.scope, v.Subject, v.Revision, v.digest) || !result.Complete {
			return ErrGap
		}
		if e = w.transaction(ctx, func(t *sql.Tx) error {
			if e := remember(ctx, t, w.scope, "entitlements", p); e != nil {
				return e
			}
			for _, m := range result.Members {
				_, e := t.ExecContext(ctx, `INSERT INTO issuer_members(stream_id,subject,connector_id,resource_id,label_sha256)
     VALUES($1,$2,$3,$4,$5)`, w.scope.StreamID, v.Subject, m.Connector, m.Resource, m.Label)
				if e != nil {
					return e
				}
			}
			r, e := t.ExecContext(ctx, `UPDATE issuer_subject SET mapped=true,mapping_version=$1,member_count=$2
   WHERE stream_id=$3 AND subject=$4 AND revision=$5 AND digest=$6 AND complete AND NOT mapped`,
				result.Version, result.Count, w.scope.StreamID, v.Subject, v.Revision, v.digest)
			if e != nil {
				return e
			}
			if n, _ := r.RowsAffected(); n != 1 {
				return ErrGap
			}
			return nil
		}); e != nil {
			return e
		}
	}
	return nil
}

func (w *worker) open(ctx context.Context, c cursor) error {
	f, e := w.cfg.floor()
	if e != nil {
		return e
	}
	cp := w.previous
	now := time.Now()
	drift := now.UnixMilli() - w.start.UnixMilli() - now.Sub(w.start).Milliseconds()
	if !now.Before(w.until) || !cp.valid(now.UnixMilli(), w.margin) || drift > w.margin || drift < -w.margin ||
		cp.Issued < f.MinimumIssuedMS || c.Cursor < f.MinimumCursor || cp.Cursor != c.Cursor || cp.Digest != c.Digest {
		return ErrUnavailable
	}
	return w.transaction(ctx, func(t *sql.Tx) error {
		r, e := t.ExecContext(ctx, `UPDATE issuer_scope s SET
   deadline=to_timestamp($2::double precision/1000),blocked=false
   FROM authority_deployment d,authority_site site
   WHERE s.stream_id=$1 AND NOT s.fault AND s.cursor=s.acknowledged AND s.cursor=s.head_cursor
   AND NOT EXISTS(SELECT FROM issuer_snapshot WHERE stream_id=$1)
   AND s.digest=s.head_digest AND s.cursor=$3 AND s.digest=$4
   AND d.id AND d.config_digest=$5 AND d.organization_id=s.org_id AND d.deployment_id=s.deployment_id
   AND site.singleton AND site.version=2 AND site.issuer=s.issuer
   AND (site.jwks_epoch>$6 OR (site.jwks_epoch=$6 AND site.jwks_sha256=$7))
   AND ($8::bigint=0 OR EXISTS (SELECT FROM issuer_events WHERE stream_id=$1 AND cursor=$8 AND digest=$9))
   AND abs(extract(epoch FROM clock_timestamp())*1000-$10::bigint)<=$11::bigint
   AND extract(epoch FROM clock_timestamp())*1000<$2::double precision`,
			w.scope.StreamID, min(cp.Expires, f.ValidUntil)-w.margin, c.Cursor, c.Digest, f.DeploymentSHA256,
			f.MinimumEpoch, f.MinimumKeyset, f.MinimumCursor, f.MinimumDigest, nowMS(), w.margin)
		if e != nil {
			return e
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return ErrDenied
		}
		return nil
	})
}
