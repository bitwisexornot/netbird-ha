// host_test.go|management/server/issuerstate/host_test.go|rev 4.1.0
package issuerstate

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestHostGrant(t *testing.T) {
	s := sample()
	s.Audience = "netbranch-dashboard"
	user, group := uuid.NewString(), strings.Repeat("c", 64)
	f := synthetic{scope: s}
	f.push(Event{Scope: "generation", Reason: "issued", Subject: &user, Group: &group, Target: strings.Repeat("a", 64), Horizon: nowMS() + 600000, Complete: true})
	grant := f.rows[0]
	grant.Reason = "host_granted"
	f.push(grant)
	grant = f.rows[1]
	cp := Checkpoint{2, grant.Digest, nowMS(), nowMS() + 12000}
	if !grant.valid(s, cp) {
		t.Fatal("valid Dashboard host event rejected")
	}
	for _, aud := range []string{"netbranch-cli", "netbranch-proxy-docs"} {
		wrong := s
		wrong.Audience = aud
		if grant.valid(wrong, cp) {
			t.Fatal("non-Dashboard host event accepted")
		}
	}
	partial := grant
	partial.Complete = false
	partial.Digest = partial.hash(s)
	if partial.valid(s, cp) {
		t.Fatal("partial grant accepted")
	}
	if !*guestFixture {
		return
	}
	t.Run("writer", func(t *testing.T) {
		ctx := t.Context()
		db, e := sql.Open("pgx", "user=postgres host=/var/run/postgresql dbname=issuer_reader_fixture sslmode=disable")
		if e != nil {
			t.Fatal(e)
		}
		defer db.Close()
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer func() {
			if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
				t.Errorf("fixture rollback: %v", err)
			}
		}()
		run := func(q string, args ...any) {
			t.Helper()
			if _, e := tx.ExecContext(ctx, q, args...); e != nil {
				t.Fatal(e)
			}
		}
		ns := "host_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		run("CREATE SCHEMA " + ns + ";SET LOCAL search_path=" + ns)
		run(baseSchema + Schema)
		run("INSERT INTO issuer_scope(stream_id,deployment_id,org_id,issuer,audience,epoch) VALUES($1,$2,$3,$4,$5,1)", s.StreamID, s.DeploymentID, s.OrgID, s.Issuer, s.Audience)
		denied := func(reason string, ev Event) {
			t.Helper()
			run("SAVEPOINT probe")
			ev.Digest = ev.hash(s)
			if !errors.Is(apply(ctx, tx, s, ev), ErrGap) {
				t.Fatalf("accepted %s", reason)
			}
			run("ROLLBACK TO SAVEPOINT probe; RELEASE SAVEPOINT probe")
		}
		denied("unsolicited host grant", grant)
		if e := apply(ctx, tx, s, f.rows[0]); e != nil {
			t.Fatal(e)
		}
		bad := grant
		bad.Cursor++
		denied("out of order grant", bad)
		bad = grant
		bad.Horizon++
		denied("altered grant horizon", bad)
		bad = grant
		other := uuid.NewString()
		bad.Subject = &other
		denied("another subject's grant", bad)
		run("SAVEPOINT before_retirement")
		run("UPDATE issuer_generation SET retired=true")
		denied("retired generation", grant)
		run("ROLLBACK TO SAVEPOINT before_retirement")
		if e := apply(ctx, tx, s, grant); e != nil {
			t.Fatal(e)
		}
		if e := apply(ctx, tx, s, grant); e != nil {
			t.Fatal("idempotent replay", e)
		}
	})
}
