// reader_startup_test.go|management/server/issuerstate/reader_startup_test.go|rev 4.2.0
package issuerstate

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type startupConnector struct {
	deadlines []time.Time
	closed    atomic.Int32
	lock      func() (bool, error)
}

func (c *startupConnector) observe(ctx context.Context) {
	d, _ := ctx.Deadline()
	c.deadlines = append(c.deadlines, d)
}

func (c *startupConnector) Connect(ctx context.Context) (driver.Conn, error) {
	c.observe(ctx)
	return &startupConnection{connector: c}, nil
}

func (c *startupConnector) Driver() driver.Driver { return startupDriver{} }

type startupDriver struct{}

func (startupDriver) Open(string) (driver.Conn, error) { return nil, errors.New("unexpected Open") }

type startupConnection struct{ connector *startupConnector }

func (*startupConnection) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected Prepare")
}

func (*startupConnection) Begin() (driver.Tx, error) { return nil, errors.New("unexpected Begin") }

func (c *startupConnection) Close() error {
	c.connector.closed.Add(1)
	return nil
}

func (c *startupConnection) QueryContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.connector.observe(ctx)
	switch {
	case strings.Contains(query, "pg_is_in_recovery"):
		return &startupRow{value: true}, nil
	case strings.Contains(query, "pg_try_advisory_lock"):
		owner, err := c.connector.lock()
		if err != nil {
			return nil, err
		}
		return &startupRow{value: owner}, nil
	default:
		return nil, errors.New("unexpected query")
	}
}

type startupRow struct {
	value bool
	read  bool
}

func (*startupRow) Columns() []string { return []string{"ok"} }
func (*startupRow) Close() error      { return nil }
func (r *startupRow) Next(dest []driver.Value) error {
	if r.read {
		return io.EOF
	}
	r.read = true
	dest[0] = r.value
	return nil
}

// Even when a driver returns success after cancellation, a possibly acquired
// session-level lock may not be pooled or passed to the protected reader.
// Explicit cancellation avoids a sleep or scheduler-dependent timeout test.
func TestReaderSessionStartupBoundAndRetirement(t *testing.T) {
	for _, tc := range []struct {
		name       string
		owner      bool
		queryError bool
		late       bool
		shorter    bool
		retire     bool
	}{
		{name: "confirmed", owner: true},
		{name: "earlier_caller_deadline", owner: true, shorter: true},
		{name: "definitely_not_owner"},
		{name: "ambiguous_lock_error", queryError: true, retire: true},
		{name: "late_lock_success", owner: true, late: true, retire: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			var callerDeadline time.Time
			if tc.shorter {
				callerDeadline = time.Now().Add(3 * time.Second)
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, callerDeadline)
				defer cancel()
			}
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			connector := &startupConnector{lock: func() (bool, error) {
				if tc.late {
					cancel()
				}
				if tc.queryError {
					return false, errors.New("ambiguous lock response")
				}
				return tc.owner, nil
			}}
			db := sql.OpenDB(connector)
			defer db.Close()
			before := time.Now()
			conn, err := acquireReaderSession(ctx, db, "reviewed-stream")
			after := time.Now()
			if tc.owner && !tc.late {
				if err != nil || conn == nil {
					t.Fatal("confirmed lock not returned")
				}
				_ = conn.Close()
			} else if conn != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatal("unconfirmed or late ownership was accepted")
			}
			if len(connector.deadlines) != 3 {
				t.Fatalf("expected pool acquisition, durability and lock, got %d", len(connector.deadlines))
			}
			d := connector.deadlines[0]
			if tc.shorter {
				if !d.Equal(callerDeadline) {
					t.Fatal("startup extended caller deadline")
				}
			} else if d.Before(before.Add(readerStartupBudget)) || d.After(after.Add(readerStartupBudget)) {
				t.Fatal("startup did not install the fixed deadline")
			}
			for _, observed := range connector.deadlines[1:] {
				if !observed.Equal(d) {
					t.Fatal("startup reset its deadline between stages")
				}
			}
			if tc.retire {
				if connector.closed.Load() != 1 || db.Stats().Idle != 0 {
					t.Fatal("ambiguous or late session returned to the pool")
				}
			} else if connector.closed.Load() != 0 || db.Stats().Idle != 1 {
				t.Fatal("definite session result unexpectedly retired connection")
			}
		})
	}
}
