// recovery_scale_test.go|management/server/issuerstate/recovery_scale_test.go|rev 4.1.0

package issuerstate

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"runtime"
	"testing"

	"github.com/google/uuid"
)

// Only the disposable PostgreSQL test consumes this flag. Zero preserves the
// short sponsor fixture. The maximum exercises the real worker's entire
// two-pass SQL recovery, including every terminal event and the lost page.
var recoveryPages = flag.Int("issuer-replay-pages", 0, "append terminal events through this page count (2..4096), requires -issuer-guest-fixture")

// The test producer retains the small known prefix and one hash per page,
// never a second, complete copy of the ledger. Any page can be reproduced
// independently after an interrupted read.
type recoverySeries struct {
	scope    Scope
	prefix   []Event
	previous []string
	head     cursor
	final    string
}

func newRecoverySeries(s Scope, prefix []Event, pages int) *recoverySeries {
	r := &recoverySeries{scope: s, prefix: prefix, previous: make([]string, pages)}
	last := Zero
	h := sha256.New()
	for i := range pages {
		r.previous[i] = last
		p := r.page("", int64(i))
		last = p.Items[31].Digest
		h.Write([]byte(p.Chunk))
	}
	r.head = cursor{int64(pages) * 32, last}
	r.final = hex.EncodeToString(h.Sum(nil))
	return r
}

func (r *recoverySeries) page(id string, page int64) snapshot {
	items := make([]Event, 32)
	prev := r.previous[page]
	h := sha256.New()
	for i := range items {
		n := int64(i) + page*32
		if n < int64(len(r.prefix)) {
			items[i] = r.prefix[n]
		} else {
			who := fmt.Sprintf("10000000-0000-4000-8000-%012x", n+1)
			items[i] = Event{
				Cursor: n + 1, Previous: prev, ID: fmt.Sprintf("20000000-0000-4000-8000-%012x", n+1),
				OperationID: fmt.Sprintf("30000000-0000-4000-8000-%012x", n+1),
				Reason:      "subject_suspended", Scope: "subject", Target: who, Subject: &who,
				Revision: 1, Effective: 1,
			}
			items[i].Digest = items[i].hash(r.scope)
		}
		prev = items[i].Digest
		h.Write([]byte(prev))
	}
	return snapshot{r.head, id, page, int64(len(r.previous)), hex.EncodeToString(h.Sum(nil)), r.final, items}
}

func (f *synthetic) head() cursor {
	if f.replay != nil {
		return f.replay.head
	}
	last := f.rows[len(f.rows)-1]
	return cursor{last.Cursor, last.Digest}
}

func TestRecoveryStreamingLimit(t *testing.T) {
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	base := heap()
	peak := base
	s := sample()
	const pages = 4096
	r := newRecoverySeries(s, nil, pages)
	a := assembly{id: uuid.NewString()}
	cp := Checkpoint{r.head.Cursor, r.head.Digest, 100, 200}
	for i := range int64(pages) {
		p := r.page(a.id, i)
		if err := a.add(s, cp, p); err != nil {
			t.Fatalf("page %d: %v", i, err)
		}
		if (i+1)%512 == 0 {
			peak = max(peak, heap())
		}
	}
	if a.next != pages || a.pos != r.head || a.pos.Cursor != 131072 {
		t.Fatal("incomplete recovery")
	}
	t.Logf("pages=%d terminal_records=%d max_sampled_live_heap_increase_bytes=%d", a.next, a.pos.Cursor, peak-base)
	if peak-base > 8<<20 {
		t.Fatal("reader or generator retained the event history")
	}
	over := r.page(a.id, 0)
	over.Cursor++
	over.Pages++
	cp.Cursor++
	if err := (&assembly{id: a.id}).add(s, cp, over); err == nil {
		t.Fatal("accepted oversized manifest")
	}
}
