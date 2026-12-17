// reader_startup_test.go|management/server/issuerstate/reader_startup_test.go|rev 4.2.0
package issuerstate

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

type startupConnector struct {
	deadlines       []time.Time
	closed          atomic.Int32
	settingRefused  bool
	settingMismatch bool
	lockCalls       int
	lock            func() (bool, error)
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

func (c *startupConnection) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.connector.observe(ctx)
	switch {
	case strings.Contains(query, "pg_is_in_recovery"):
		return &startupRow{value: true}, nil
	case strings.Contains(query, "set_config('idle_session_timeout'"), strings.Contains(query, "bool_and(unit='ms'"):
		if len(args) != 2 || args[0].Value != int64(readerIdleSessionLimitMS) || args[1].Value != int64(readerIdleTransactionLimitMS) {
			return nil, errors.New("unexpected idle limits")
		}
		if strings.Contains(query, "set_config('idle_session_timeout'") && c.connector.settingRefused {
			return nil, errors.New("idle setting refused")
		}
		return &startupRow{value: !strings.Contains(query, "bool_and(unit='ms'") || !c.connector.settingMismatch}, nil
	case strings.Contains(query, "pg_try_advisory_lock"):
		c.connector.lockCalls++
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
		name            string
		owner           bool
		queryError      bool
		late            bool
		shorter         bool
		settingRefused  bool
		settingMismatch bool
		expectedStages  int
	}{
		{name: "confirmed", owner: true, expectedStages: 5},
		{name: "earlier_caller_deadline", owner: true, shorter: true, expectedStages: 5},
		{name: "definitely_not_owner", expectedStages: 5},
		{name: "ambiguous_lock_error", queryError: true, expectedStages: 5},
		{name: "late_lock_success", owner: true, late: true, expectedStages: 5},
		{name: "idle_limits_refused", settingRefused: true, expectedStages: 3},
		{name: "idle_limits_unverified", settingMismatch: true, expectedStages: 4},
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
			connector := &startupConnector{settingRefused: tc.settingRefused, settingMismatch: tc.settingMismatch, lock: func() (bool, error) {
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
				retireReaderSession(conn)
			} else if conn != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatal("unconfirmed or late ownership was accepted")
			}
			if len(connector.deadlines) != tc.expectedStages {
				t.Fatalf("expected %d startup stages, got %d", tc.expectedStages, len(connector.deadlines))
			}
			if (tc.settingRefused || tc.settingMismatch) && connector.lockCalls != 0 {
				t.Fatal("attempted lock before effective idle limits verified")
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
			if connector.closed.Load() != 1 || db.Stats().Idle != 0 {
				t.Fatal("dedicated reader session returned to the pool")
			}
		})
	}
}

// Test on disposable PostgreSQL only. An idle owner is left connected on
// purpose: the observer must acquire the lock through server-enforced expiry,
// without a client-side disconnect, forced backend termination or lock theft.
func TestReaderSessionPostgresIdleFence(t *testing.T) {
	if !*guestFixture {
		t.Skip("requires isolated issuer_reader_fixture in a Debian guest")
	}
	if !regexp.MustCompile(`^issuer_[a-z0-9_]{1,48}_fixture$`).MatchString(*issuerWriterDatabase) {
		t.Fatal("disposable issuer database name required")
	}
	for _, strict := range []bool{false, true} {
		name := "session_idle"
		if strict {
			name = "stricter_idle_transaction_and_active_query"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
			defer cancel()
			db, err := sql.Open("pgx", "user=postgres host=/var/run/postgresql dbname="+*issuerWriterDatabase+" sslmode=disable")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMaxOpenConns(2)
			db.SetMaxIdleConns(2)
			observer, err := db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer retireReaderSession(observer)
			settings := func(c *sql.Conn) (int, int, int) {
				t.Helper()
				var pid, idle, txIdle int
				err := c.QueryRowContext(ctx, `SELECT pg_backend_pid(),
 (SELECT setting::int FROM pg_catalog.pg_settings WHERE name='idle_session_timeout'),
 (SELECT setting::int FROM pg_catalog.pg_settings WHERE name='idle_in_transaction_session_timeout')`).Scan(&pid, &idle, &txIdle)
				if err != nil {
					t.Fatal(err)
				}
				return pid, idle, txIdle
			}
			_, originalIdle, originalTxIdle := settings(observer)
			want := func(original, maximum int) int {
				if original > 0 {
					return min(original, maximum)
				}
				return maximum
			}
			wantIdle, wantTxIdle := want(originalIdle, readerIdleSessionLimitMS), want(originalTxIdle, readerIdleTransactionLimitMS)
			if strict {
				// Prepare a stricter session in this dedicated test pool. Never
				// relax a deployed stricter policy, nor use configured site roles.
				prepared, err := db.Conn(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = prepared.ExecContext(ctx, `SELECT pg_catalog.set_config('idle_session_timeout','2000ms',false),
 pg_catalog.set_config('idle_in_transaction_session_timeout','3000ms',false)`); err != nil {
					retireReaderSession(prepared)
					t.Fatal(err)
				}
				if err = prepared.Close(); err != nil {
					t.Fatal(err)
				}
				wantIdle, wantTxIdle = 2000, 3000
			}
			key := uuid.NewString()
			owner, err := acquireReaderSession(ctx, db, key)
			if err != nil {
				t.Fatal(err)
			}
			defer retireReaderSession(owner)
			pid, idle, txIdle := settings(owner)
			if idle != wantIdle || txIdle != wantTxIdle {
				t.Fatalf("expected idle limits %d/%dms, got %d/%dms", wantIdle, wantTxIdle, idle, txIdle)
			}
			try := func() bool {
				t.Helper()
				var held bool
				if err := observer.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1,0))`, "issuerstate/2/"+key).Scan(&held); err != nil {
					t.Fatal(err)
				}
				return held
			}
			if try() {
				t.Fatal("second session acquired existing advisory lock")
			}
			limit := wantIdle
			if strict {
				// A query active longer than the idle-session limit remains
				// valid; neither idle GUC is a statement timeout.
				if _, err := owner.ExecContext(ctx, `SELECT pg_sleep(3)`); err != nil {
					t.Fatalf("recorded idle limit truncated an active query: %v", err)
				}
				tx, err := owner.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				// PostgreSQL intentionally ends this session. Release the local
				// transaction even if the backend has already disconnected.
				defer func() { _ = tx.Rollback() }()
				if _, err = tx.ExecContext(ctx, `SELECT 1`); err != nil {
					t.Fatal(err)
				}
				limit = wantTxIdle
			}
			start := time.Now()
			maxWait := time.Duration(limit)*time.Millisecond + 8*time.Second
			for !try() {
				if time.Since(start) >= maxWait {
					t.Fatal("PostgreSQL did not release the idle session's advisory lock")
				}
				select {
				case <-ctx.Done():
					t.Fatal("idle lock qualification deadline expired")
				case <-time.After(100 * time.Millisecond):
				}
			}
			// Polling does not touch the owning session. A new independent
			// owner is proof that the original server lock was released.
			t.Logf("idle advisory lock reacquired after %v (server idle limit %dms)", time.Since(start), limit)
			var released bool
			if err := observer.QueryRowContext(ctx, `SELECT pg_advisory_unlock(hashtextextended($1,0))`, "issuerstate/2/"+key).Scan(&released); err != nil || !released {
				t.Fatal("observer did not hold recovered lock", err)
			}
			var remaining bool
			if err := observer.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity WHERE pid=$1 AND state IN ('idle','idle in transaction','active'))`, pid).Scan(&remaining); err != nil || remaining {
				t.Fatal("previous idle owner remained active", err)
			}
			_, observerIdle, observerTxIdle := settings(observer)
			if observerIdle != originalIdle || observerTxIdle != originalTxIdle {
				t.Fatal("reader-specific settings leaked to independent session")
			}
		})
	}
}
