// snapshot.go|management/server/issuerstate/snapshot.go|rev 4.1.0

package issuerstate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/google/uuid"
)

type assembly struct {
	id    string
	next  int64
	count int64
	mark  cursor
	final string
	pos   cursor
	sum   hash.Hash
}

func (a *assembly) add(s Scope, cp Checkpoint, page snapshot) error {
	if page.ID != a.id || page.Page != a.next || page.Page < 0 || page.Page >= page.Pages ||
		page.Cursor < 0 || page.Cursor > 131072 || page.Cursor > cp.Cursor || !transport.Digest(page.Digest) ||
		page.Pages != max(int64(1), (page.Cursor+31)/32) || !transport.Digest(page.Final) ||
		int64(len(page.Items)) != min(int64(32), page.Cursor-page.Page*32) {
		return ErrGap
	}
	if a.next == 0 {
		a.pos = cursor{0, Zero}
		a.mark = page.cursor
		a.count = page.Pages
		a.final = page.Final
		a.sum = sha256.New()
	}
	if page.Pages != a.count || page.cursor != a.mark || page.Final != a.final {
		return ErrGap
	}
	h := sha256.New()
	pos, e := advance(s, cp, a.pos, page.Items)
	if e != nil {
		return e
	}
	for _, ev := range page.Items {
		if _, err := io.WriteString(h, ev.Digest); err != nil {
			return ErrInvalid
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != page.Chunk {
		return ErrGap
	}
	if _, err := io.WriteString(a.sum, page.Chunk); err != nil {
		return ErrInvalid
	}
	a.pos = pos
	a.next++
	if a.next == a.count && (a.pos != a.mark || hex.EncodeToString(a.sum.Sum(nil)) != a.final) {
		return ErrGap
	}
	return nil
}

// restore recovers missing suffixes only from a verified snapshot that also
// proves the existing prefix. Neither a new reader process nor a replacement
// upstream stream may discard a terminal event or local authorization fence.
func (w *worker) restore(ctx context.Context, old cursor) (cursor, error) {
	id := w.scope.StreamID
	var a assembly
	if err := w.close(false); err != nil {
		return old, err
	}
	// The maximum 4096 pinned page digests occupy 128 KiB. The full
	// projection stays closed throughout page materialization and replay.
	var pages [][sha256.Size]byte
	e := w.db.QueryRowContext(ctx, `INSERT INTO issuer_snapshot(stream_id,operation_id) VALUES($1,$2)
  ON CONFLICT(stream_id) DO UPDATE SET stream_id=excluded.stream_id RETURNING operation_id`, id, uuid.NewString()).Scan(&a.id)
	if e != nil {
		return old, e
	}
	for {
		var page snapshot
		p, err := w.call(ctx, "snapshot", struct {
			ID   string `json:"snapshot_id"`
			Page int64  `json:"page"`
		}{a.id, a.next}, &page)
		if err != nil {
			return old, err
		}
		if err = a.add(w.scope, p.cp, page); err != nil {
			return old, err
		}
		for _, ev := range page.Items {
			if ev.Cursor == old.Cursor && ev.Digest != old.Digest {
				return old, ErrGap
			}
		}
		body, err := json.Marshal(page)
		if err != nil {
			return old, err
		}
		pages = append(pages, sha256.Sum256(body))
		if err = w.transaction(ctx, func(t *sql.Tx) error {
			if e := remember(ctx, t, w.scope, "snapshot", p); e != nil {
				return e
			}
			r, e := t.ExecContext(ctx, `INSERT INTO issuer_pages(stream_id,operation_id,page,content)
    VALUES($1,$2,$3,$4) ON CONFLICT(stream_id,operation_id,page) DO UPDATE SET content=excluded.content
    WHERE issuer_pages.content=excluded.content`, id, a.id, page.Page, body)
			if e != nil {
				return e
			}
			if n, _ := r.RowsAffected(); n != 1 {
				return ErrGap
			}
			return nil
		}); err != nil {
			return old, err
		}
		if a.next == a.count {
			break
		}
	}
	if a.mark.Cursor < old.Cursor {
		return old, ErrGap
	}
	// Verify the pinned snapshot, existing prefix and complete manifest before
	// doing any work. Partial work remains closed. Terminal fences may take
	// effect immediately. A crash resumes the same operation, and identical
	// events carry no duplicate effects. No page advances the accepted cursor.
	for i, digest := range pages {
		err := w.transaction(ctx, func(t *sql.Tx) error {
			var raw []byte
			if err := t.QueryRowContext(ctx, `SELECT p.content FROM issuer_pages p
      JOIN issuer_snapshot h USING(stream_id,operation_id)
      JOIN issuer_scope s USING(stream_id)
      WHERE p.stream_id=$1 AND p.operation_id=$2 AND p.page=$3
       AND s.blocked AND s.cursor=$4 AND s.digest=$5 FOR UPDATE OF p,h`, id, a.id, i, old.Cursor, old.Digest).Scan(&raw); err != nil {
				return err
			}
			var page snapshot
			if sha256.Sum256(raw) != digest || transport.Decode(raw, &page) != nil {
				return ErrGap
			}
			first, err := appliedPrefix(ctx, t, id, page.Items)
			if err != nil {
				return err
			}
			for _, ev := range page.Items[first:] {
				if err := apply(ctx, t, w.scope, ev); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return old, err
		}
	}
	err := w.transaction(ctx, func(t *sql.Tx) error {
		res, err := t.ExecContext(ctx, `DELETE FROM issuer_snapshot WHERE stream_id=$1 AND operation_id=$2
   AND EXISTS(SELECT FROM issuer_scope WHERE stream_id=$1 AND blocked AND cursor=$3 AND digest=$4)`, id, a.id, old.Cursor, old.Digest)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrGap
		}
		if a.mark.Cursor > old.Cursor {
			if e := commitPrefix(ctx, t, w.scope, a.mark); e != nil {
				return e
			}
		}
		_, e := t.ExecContext(ctx, `UPDATE issuer_scope SET fault=false,blocked=true WHERE stream_id=$1`, id)
		return e
	})
	if err != nil {
		return old, err
	}
	return a.mark, nil
}

// appliedPrefix verifies a page already committed before a crash without
// issuing three round trips per event. The stream row lock serializes writers.
// The page was fully hash-checked before entry. Require the same immutable
// identity and observation checks as apply, including an exact cursor order.
// Missing suffixes still pass through apply for every transactional effect.
func appliedPrefix(ctx context.Context, t *sql.Tx, id string, items []Event) (int, error) {
	if len(items) == 0 {
		return 0, nil
	}
	rows, err := t.QueryContext(ctx, `SELECT e.cursor,e.event_id,e.digest,o.digest IS NULL OR e.digest=o.digest
 FROM issuer_events e LEFT JOIN issuer_observed o USING(stream_id,cursor)
 WHERE e.stream_id=$1 AND e.cursor BETWEEN $2 AND $3 ORDER BY e.cursor`,
		id, items[0].Cursor, items[len(items)-1].Cursor)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var n int
	for rows.Next() {
		var pos int64
		var event, digest string
		var agrees bool
		if err := rows.Scan(&pos, &event, &digest, &agrees); err != nil {
			return 0, err
		}
		if !agrees || n >= len(items) || items[n].Cursor != pos || items[n].ID != event || items[n].Digest != digest {
			return 0, ErrGap
		}
		n++
	}
	return n, rows.Err()
}
