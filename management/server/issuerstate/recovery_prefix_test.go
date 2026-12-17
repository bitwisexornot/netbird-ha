// recovery_prefix_test.go|management/server/issuerstate/recovery_prefix_test.go|rev 4.1.0

package issuerstate

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

// The default test connection is a disposable guest only. Restrict all
// changes to transaction-local temporary tables. Keep the actual production
// prefix comparison and event hash chain intact.
func TestRecoveryPrefix(t *testing.T) {
	if !*guestFixture {
		t.Skip("requires isolated guest database")
	}
	db, err := sql.Open("pgx", "user=postgres host=/var/run/postgresql dbname=issuer_reader_fixture sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Errorf("fixture rollback: %v", err)
		}
	}()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, e := tx.ExecContext(ctx, q, args...); e != nil {
			t.Fatal(e)
		}
	}
	exec("CREATE TEMP TABLE issuer_events(stream_id uuid,cursor bigint,event_id uuid,digest text,PRIMARY KEY(stream_id,cursor)) ON COMMIT DROP")
	exec("CREATE TEMP TABLE issuer_observed(stream_id uuid,cursor bigint,digest text,PRIMARY KEY(stream_id,cursor)) ON COMMIT DROP")
	s := sample()
	events := newRecoverySeries(s, nil, 1).page("", 0).Items
	check := func(label string, want int, wantErr error) {
		t.Helper()
		n, e := appliedPrefix(ctx, tx, s.StreamID, events)
		if n != want || !errors.Is(e, wantErr) {
			t.Fatalf("%s: got prefix %d error %v", label, n, e)
		}
	}
	check("empty", 0, nil)
	insert := func(ev Event) {
		exec("INSERT INTO issuer_events VALUES ($1,$2,$3,$4)", s.StreamID, ev.Cursor, ev.ID, ev.Digest)
	}
	insert(events[0])
	check("one", 1, nil)
	insert(events[2])
	check("hole", 0, ErrGap)
	insert(events[1])
	check("partial page", 3, nil)
	for _, v := range events[3:] {
		insert(v)
	}
	check("complete", 32, nil)
	exec("INSERT INTO issuer_observed VALUES ($1,$2,$3)", s.StreamID, events[31].Cursor, events[31].Digest)
	check("correct observation", 32, nil)
	exec("UPDATE issuer_observed SET digest=$1", Zero)
	check("conflicting observation", 0, ErrGap)
	exec("DELETE FROM issuer_observed")
	exec("UPDATE issuer_events SET event_id=$1 WHERE cursor=32", events[0].ID)
	check("wrong id at last cursor", 0, ErrGap)
	exec("UPDATE issuer_events SET event_id=$1,digest=$2 WHERE cursor=32", events[31].ID, events[0].Digest)
	check("wrong digest at last cursor", 0, ErrGap)
	exec("DELETE FROM issuer_events WHERE cursor=1")
	check("missing first cursor", 0, ErrGap)
}
