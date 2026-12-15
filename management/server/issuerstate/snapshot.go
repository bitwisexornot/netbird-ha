// snapshot.go|management/server/issuerstate/snapshot.go|rev 2.0.0

package issuerstate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"

	"github.com/google/uuid"
	"github.com/netbirdio/netbird/management/server/issuerstate/transport"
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
		io.WriteString(h, ev.Digest)
	}
	if hex.EncodeToString(h.Sum(nil)) != page.Chunk {
		return ErrGap
	}
	io.WriteString(a.sum, page.Chunk)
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
		body, err := json.Marshal(page)
		if err != nil {
			return old, err
		}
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
	// Recheck staged bytes under the same lock as the atomic publication. A
	// transaction abort leaves the previous projection and stronger fences intact.
	err := w.transaction(ctx, func(t *sql.Tx) error {
		verify := assembly{id: a.id}
		for i := int64(0); i < a.count; i++ {
			var raw []byte
			if e := t.QueryRowContext(ctx, `SELECT content FROM issuer_pages WHERE stream_id=$1 AND operation_id=$2 AND page=$3 FOR UPDATE`, id, a.id, i).Scan(&raw); e != nil {
				return e
			}
			var page snapshot
			if transport.Decode(raw, &page) != nil || verify.add(w.scope, w.previous, page) != nil {
				return ErrGap
			}
			for _, ev := range page.Items {
				if ev.Cursor == old.Cursor && ev.Digest != old.Digest {
					return ErrGap
				}
				if e := apply(ctx, t, w.scope, ev); e != nil {
					return e
				}
			}
		}
		if verify.mark != a.mark || verify.final != a.final || verify.count != a.count {
			return ErrGap
		}
		if a.mark.Cursor > old.Cursor {
			if e := commitPrefix(ctx, t, w.scope, a.mark); e != nil {
				return e
			}
		}
		if _, e := t.ExecContext(ctx, `DELETE FROM issuer_snapshot WHERE stream_id=$1 AND operation_id=$2`, id, a.id); e != nil {
			return e
		}
		_, e := t.ExecContext(ctx, `UPDATE issuer_scope SET fault=false,blocked=true WHERE stream_id=$1`, id)
		return e
	})
	if err != nil {
		return old, err
	}
	return a.mark, nil
}
