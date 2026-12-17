// observer_trace.go|management/internals/modules/mcpapi/observer_trace.go|rev 4.2.0
//go:build mcpdiagnostics

package mcpapi

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// Diagnostic-only fixed fields. No API accepts a request, error or destination.
// A trace belongs to a single goroutine. Emit at most one bounded record after
// each transaction, so trace I/O cannot change any intermediate time stamps.
type observerTrace struct {
	source             string
	start, last, until time.Time
	current            string
	stamps             [16]struct {
		name         string
		microseconds int64
	}
	used int
}

func beginTrace(source string, start, until time.Time) *observerTrace {
	return &observerTrace{source: source, start: start, last: start, until: until}
}

func (t *observerTrace) phase(name string) {
	now := time.Now()
	if t.current != "" && t.used < len(t.stamps) {
		s := &t.stamps[t.used]
		s.name = t.current
		s.microseconds = now.Sub(t.last).Microseconds()
		t.used++
	}
	t.last = now
	t.current = name
}

func (t *observerTrace) finish(ok bool) {
	last := t.current
	t.phase("")
	state := "ok"
	if !ok {
		state = "refused"
	}
	if !t.last.Before(t.until) {
		state = "deadline"
	}
	var buf strings.Builder
	fmt.Fprintf(&buf, "mcp-time role=%s status=%s last=%s total_us=%d budget_us=%d", t.source, state, last, t.last.Sub(t.start).Microseconds(), t.until.Sub(t.start).Microseconds())
	for _, s := range t.stamps[:t.used] {
		fmt.Fprintf(&buf, " %s_us=%d", s.name, s.microseconds)
	}
	buf.WriteByte('\n')
	_, _ = os.Stdout.WriteString(buf.String())
}
