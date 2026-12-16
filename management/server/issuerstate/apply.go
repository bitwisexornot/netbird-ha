// apply.go|management/server/issuerstate/apply.go|rev 4.0.0

package issuerstate

import (
	"context"
	"database/sql"
	"errors"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/google/uuid"
)

// All writes, including withdrawal publication and the acknowledgment UUID,
// share the transaction that accepts a signed prefix.
func apply(ctx context.Context, t *sql.Tx, s Scope, ev Event) error {
	id := s.StreamID
	var agrees bool
	if err := t.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM issuer_observed WHERE stream_id=$1 AND cursor=$2 AND digest<>$3)`, id, ev.Cursor, ev.Digest).Scan(&agrees); err != nil {
		return err
	}
	if !agrees {
		return ErrGap
	}
	res, e := t.ExecContext(ctx, `INSERT INTO issuer_events(stream_id,cursor,digest,event_id,operation_id,scope,reason,subject,target,revision,effective_ms)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING`, id, ev.Cursor, ev.Digest, ev.ID, ev.OperationID, ev.Scope, ev.Reason, ev.Subject, ev.Target, ev.Revision, ev.Effective)
	if e != nil {
		return e
	}
	n, e := res.RowsAffected()
	if e != nil {
		return e
	}
	if n == 0 {
		if e = t.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM issuer_events WHERE stream_id=$1 AND cursor=$2 AND event_id=$3 AND digest=$4)`, id, ev.Cursor, ev.ID, ev.Digest).Scan(&agrees); e != nil {
			return e
		}
		if !agrees {
			return ErrGap
		}
		return nil
	}
	switch ev.Scope {
	case "generation":
		if ev.Reason == "host_granted" {
			// Never turn a label, owner privilege or CLI generation into a host grant.
			if s.Audience != "netbranch-dashboard" || !ev.Complete || ev.Group == nil {
				return ErrGap
			}
			err := t.QueryRowContext(ctx, `SELECT EXISTS (
              SELECT FROM issuer_generation g JOIN issuer_events i ON i.stream_id=g.stream_id
              AND i.target=g.correlation AND i.subject=g.subject AND i.revision=g.revision
              AND i.scope='generation' AND i.reason='issued' AND i.cursor=$7::bigint-1
              WHERE g.stream_id=$1 AND g.correlation=$2 AND g.subject=$3 AND g.revision=$4
              AND g.entitlement=$5 AND g.horizon_ms=$6 AND g.complete AND NOT g.retired)`,
				id, ev.Target, ev.Subject, ev.Revision, ev.Group, ev.Horizon, ev.Cursor).Scan(&agrees)
			if err != nil {
				return err
			}
			if !agrees {
				return ErrGap
			}
			return nil
		}
		if ev.Reason == "issued" {
			result, err := t.ExecContext(ctx, `INSERT INTO issuer_generation(stream_id,correlation,subject,revision,entitlement,horizon_ms,complete)
    VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, id, ev.Target, ev.Subject, ev.Revision, ev.Group, ev.Horizon, ev.Complete)
			if err != nil {
				return err
			}
			if n, _ := result.RowsAffected(); n != 1 {
				return ErrGap
			}
			return refreshSubject(ctx, t, s, ev)
		}
		// Retire only leases bound to this signed generation in this transaction.
		result, err := t.ExecContext(ctx, `INSERT INTO issuer_generation(stream_id,correlation,subject,revision,entitlement,horizon_ms,complete,retired)
    VALUES($1,$2,$3,$4,$5,$6,false,true)
    ON CONFLICT(stream_id,correlation) DO UPDATE SET retired=true
    WHERE issuer_generation.subject=excluded.subject AND issuer_generation.revision=excluded.revision
       AND (excluded.entitlement='' OR issuer_generation.entitlement=excluded.entitlement)
       AND (excluded.horizon_ms=0 OR issuer_generation.horizon_ms=excluded.horizon_ms)`,
			id, ev.Target, ev.Subject, ev.Revision, unbox(ev.Group), ev.Horizon)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return ErrGap
		}
		_, e = t.ExecContext(ctx, `UPDATE authority_receipts SET outcome='withdrawn',resolved_at=clock_timestamp()
    WHERE token_sha256=$1 AND subject=$2 AND outcome='pending'`, ev.Target, ev.Subject)
		if e != nil || s.Audience != "netbranch-cli" {
			return e
		}
		return withdraw(ctx, t, s, ev)
	case "entitlement":
		return refreshSubject(ctx, t, s, ev)
	case "application":
		// A grant or registry event identifies only the audience. Keep
		// its evidence in issuer_events. The source also retires each
		// affected generation. An application fence would retire unrelated
		// sponsored credentials via the credential authority trigger.
		switch ev.Reason {
		case "signer_withdrawn":
			ev.Scope = "signer"
		case "commissioned", "grant_withdrawn", "registry_withdrawn":
			return nil
		}
	case "peer":
		if ev.Group != nil {
			// A generation-scoped peer retirement is a confirmation of the
			// preceding token retirement, never a permanent administrative fence.
			// A user can log out without ever attempting admission.
			var bound bool
			e = t.QueryRowContext(ctx, `SELECT EXISTS (
       SELECT FROM issuer_generation g JOIN issuer_events p
        ON p.stream_id=g.stream_id AND p.scope='generation' AND p.reason<>'issued'
        AND p.target=g.correlation AND p.subject=g.subject AND p.cursor=$5::bigint-1 AND p.revision=g.revision
       WHERE g.stream_id=$1 AND g.correlation=$2 AND g.subject=$3
        AND g.horizon_ms=$4 AND g.retired AND $7::bigint=$5
        AND NOT EXISTS (SELECT FROM authority_receipts r WHERE r.token_sha256=g.correlation
         AND (r.subject<>g.subject OR encode(sha256(convert_to('netbranch/resource-peer','UTF8')
          ||decode('00','hex')||decode(r.peer_key,'base64')),'hex')<>$6))
        )`, id, ev.Group, ev.Subject, ev.Horizon, ev.Cursor, ev.Target, ev.Revision).Scan(&bound)
			if e != nil {
				return e
			}
			if !bound {
				return ErrGap
			}
			return nil
		}
		// Unknown targets cannot be safely mapped. Refuse the entire scope pending
		// operator reconciliation, even if the issuer command arrived out of order.
		var known bool
		e = t.QueryRowContext(ctx, `WITH owners AS (
     SELECT l.subject FROM authority_leases l
      JOIN authority_deployment d ON d.id AND d.cli_stream=l.issuer_stream_id
      JOIN issuer_scope local_scope ON local_scope.stream_id=$2 AND local_scope.org_id=d.organization_id
        AND local_scope.deployment_id=d.deployment_id
      WHERE (local_scope.stream_id=d.cli_stream OR local_scope.audience LIKE 'netbranch-proxy-%')
       AND encode(sha256(convert_to('netbranch/resource-peer','UTF8')||decode('00','hex')||decode(peer_key,'base64')),'hex')=$3
     UNION ALL SELECT subject FROM issuer_sponsors WHERE stream_id=$2 AND peer_sha256=$3 AND $4::text='netbranch-cli'
     UNION ALL SELECT subject FROM issuer_peer_bindings WHERE peer_sha256=$3 AND $4::text='netbranch-cli'
    ) SELECT COALESCE(bool_and(subject=$1),false) FROM owners`, ev.Subject, id, ev.Target, s.Audience).Scan(&known)
		if e != nil {
			return e
		}
		if !known {
			return ErrGap
		}
	case "subject", "resource":
	default:
		return ErrInvalid
	}
	return fence(ctx, t, s, ev)
}

func refreshSubject(ctx context.Context, t *sql.Tx, s Scope, ev Event) error {
	id := s.StreamID
	var old int64
	var digest string
	var complete bool
	err := t.QueryRowContext(ctx, `SELECT revision,digest,complete FROM issuer_subject WHERE stream_id=$1 AND subject=$2 FOR UPDATE`, id, ev.Subject).Scan(&old, &digest, &complete)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if old > ev.Revision {
		return nil
	}
	if old == ev.Revision {
		if digest != unbox(ev.Group) || complete != ev.Complete {
			return ErrGap
		}
		return nil
	}
	if old > 0 || !ev.Complete {
		change := ev
		change.Scope = "entitlement"
		change.Target = unbox(ev.Subject)
		if ev.Complete {
			change.Reason = "membership_changed"
		} else {
			change.Reason = "source_withdrawn"
		}
		if e := fence(ctx, t, s, change); e != nil {
			return e
		}
	}
	_, err = t.ExecContext(ctx, `INSERT INTO issuer_subject(stream_id,subject,revision,digest,complete)
 VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(stream_id,subject) DO UPDATE SET revision=excluded.revision,digest=excluded.digest,
 complete=excluded.complete,mapped=false,mapping_version=0,member_count=0,resolve_after=statement_timestamp(),resolve_attempts=0`, id, ev.Subject, ev.Revision, ev.Group, ev.Complete)
	if err != nil {
		return err
	}
	_, err = t.ExecContext(ctx, `DELETE FROM issuer_members WHERE stream_id=$1 AND subject=$2`, id, ev.Subject)
	return err
}

func fence(ctx context.Context, t *sql.Tx, s Scope, ev Event) error {
	_, err := t.ExecContext(ctx, `INSERT INTO issuer_fence(stream_id,scope,target,subject,reason,revision) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, s.StreamID, ev.Scope, ev.Target, ev.Subject, ev.Reason, ev.Revision)
	if err != nil || s.Audience != "netbranch-cli" {
		return err
	}
	if ev.Scope == "resource" {
		return nil
	}
	return withdraw(ctx, t, s, ev)
}

func withdraw(ctx context.Context, t *sql.Tx, s Scope, ev Event) error {
	// Include uncommitted registration attempts whose lease has not been bound
	// to an issuer yet. Only the exact peer is selected for peer withdrawal.
	_, err := t.ExecContext(ctx, `WITH targets AS MATERIALIZED (
   SELECT l.peer_key,l.account_id FROM authority_leases l
   WHERE (l.issuer_stream_id=$1 OR l.issuer_stream_id IS NULL)
   AND ($2::uuid IS NULL OR l.subject=$2)
   AND CASE
    WHEN $3='generation' THEN l.issuer_stream_id=$1 AND l.issuer_token=$4 AND l.deadline IS NOT NULL
    WHEN $3='signer' AND $5='signer_withdrawn' THEN l.issuer_stream_id=$1 AND l.issuer_signer=$4 AND l.deadline IS NOT NULL
    WHEN $3='application' THEN $5 IN ('organization_disabled','scope_suspended')
    WHEN $3='peer' THEN encode(sha256(convert_to('netbranch/resource-peer','UTF8')||decode('00','hex')||decode(l.peer_key,'base64')),'hex')=$4 ELSE $3 IN ('subject','entitlement') AND l.subject=$2 END
 ), accounts_locked AS MATERIALIZED (
   SELECT id FROM accounts WHERE id IN(SELECT account_id FROM targets) ORDER BY id FOR UPDATE
 ), retired AS (
   UPDATE authority_leases l SET deadline=NULL,revision=revision+1,dirty=true,
    withdrawn_at=greatest(withdrawn_at,floor(extract(epoch FROM clock_timestamp()))::bigint)
   FROM targets q JOIN accounts_locked a ON q.account_id=a.id
   WHERE l.peer_key=q.peer_key RETURNING l.peer_key,l.account_id
 ), abandoned AS (
   UPDATE authority_receipts SET outcome='withdrawn',resolved_at=clock_timestamp()
   WHERE outcome='pending' AND $3<>'generation' AND $5<>'signer_withdrawn' AND peer_key IN(SELECT peer_key FROM retired)
 ), changed AS (
   UPDATE accounts SET network_serial=network_serial+1 WHERE id IN(SELECT account_id FROM retired)
   RETURNING id,network_serial
 ) INSERT INTO authority_notifications(account_id,revision) SELECT id,network_serial FROM changed
 ON CONFLICT(account_id) DO UPDATE SET revision=greatest(authority_notifications.revision,excluded.revision)`,
		s.StreamID, ev.Subject, ev.Scope, ev.Target, ev.Reason)
	return err
}

func remember(ctx context.Context, t *sql.Tx, s Scope, kind string, p proof) error {
	id := s.StreamID
	cp := p.cp
	if !cp.valid(nowMS(), 0) {
		return ErrUnavailable
	}
	_, err := t.ExecContext(ctx, `INSERT INTO issuer_evidence(stream_id,request_sha256,response_sha256,action,envelope,response_signature,signing_sha256,client_sha256) VALUES($1,$2,$3,$4,$5,$6,$7,$8)
 ON CONFLICT DO NOTHING`, id, p.request, transport.SHA256(p.raw), kind, p.raw, p.evidence.Signature, p.evidence.SigningSHA256, p.evidence.ClientSHA256)
	if err != nil {
		return err
	}
	res, err := t.ExecContext(ctx, `INSERT INTO issuer_observed(stream_id,cursor,digest) VALUES($1,$2,$3)
 ON CONFLICT(stream_id,cursor) DO UPDATE SET digest=excluded.digest WHERE issuer_observed.digest=excluded.digest`, id, cp.Cursor, cp.Digest)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrGap
	}
	res, err = t.ExecContext(ctx, `UPDATE issuer_scope SET head_cursor=$2,head_digest=$3,issued_ms=$4,expires_ms=$5,
 blocked=blocked OR cursor<>$2, last_apply=clock_timestamp()
 WHERE stream_id=$1 AND head_cursor<=$2 AND issued_ms<=$4 AND (head_cursor<>$2 OR head_digest=$3)
 AND (issued_ms<>$4 OR expires_ms>=$5)`, id, cp.Cursor, cp.Digest, cp.Issued, cp.Expires)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrGap
	}
	return nil
}

func commitPrefix(ctx context.Context, t *sql.Tx, s Scope, c cursor) error {
	if _, err := t.ExecContext(ctx, `UPDATE issuer_scope SET cursor=$2,digest=$3,blocked=true WHERE stream_id=$1`, s.StreamID, c.Cursor, c.Digest); err != nil {
		return err
	}
	_, err := t.ExecContext(ctx, `INSERT INTO issuer_outbox(stream_id,cursor,digest,operation_id) VALUES($1,$2,$3,$4)`, s.StreamID, c.Cursor, c.Digest, uuid.NewString())
	return err
}
