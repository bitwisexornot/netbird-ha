// recovery_restart_test.go|management/server/issuerstate/recovery_restart_test.go|rev 4.1.0
package issuerstate

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

var restartFixture = flag.Bool("issuer-restart-fixture", false, "resume the unique interrupted full-size PostgreSQL qualification fixture")

// Only use after an unclean shutdown of the isolated maximum-volume guest
// test during event replay. Recover the test producer's small prefix from
// the first two immutable pages, independently regenerate the remaining
// 131037 records and require the exact old operation, hash, trust and floor.
// Never reissue a floor, extend a token or remove retained negative history.
func TestRestartInterruptedReplay(t *testing.T) {
	if !*guestFixture || !*restartFixture {
		t.Skip("requires an interrupted isolated PostgreSQL fixture")
	}
	ctx := context.Background()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	db, e := sql.Open("pgx", "user=postgres host=/var/run/postgresql dbname=issuer_reader_fixture sslmode=disable")
	must(e)
	defer db.Close()
	c, e := db.Conn(ctx)
	must(e)
	defer c.Close()
	var schema string
	must(c.QueryRowContext(ctx, `SELECT min(nspname) FROM pg_namespace WHERE nspname LIKE 'case_%' HAVING count(*)=1`).Scan(&schema))
	if !regexp.MustCompile("^case_[0-9a-f]{32}$").MatchString(schema) {
		t.Fatal("unexpected namespace")
	}
	_, e = c.ExecContext(ctx, "SET search_path TO "+schema)
	must(e)
	count := func(q string, want int) {
		t.Helper()
		var n int
		must(c.QueryRowContext(ctx, "SELECT count(*) FROM "+q).Scan(&n))
		if n != want {
			t.Fatalf("%s: %d != %d", q, n, want)
		}
	}
	floors, e := filepath.Glob("/var/lib/postgresql/issuer-*/floor.json")
	must(e)
	if len(floors) != 1 {
		t.Fatal("unique retained fixture floor required")
	}
	cfg := Config{FloorFile: floors[0], UncertaintyMS: 1000}
	cfg.Transport.ClientSHA256 = transport.SHA256([]byte("probe"))
	s := &cfg.Scope
	s.Protocol = 1
	var current, head int64
	var anchor, headHash string
	var approved Sponsor
	var operation string
	must(c.QueryRowContext(ctx, `SELECT stream_id,deployment_id,org_id,issuer,audience,epoch,cursor,head_cursor,head_digest,anchor_digest FROM issuer_scope WHERE blocked`).Scan(&s.StreamID, &s.DeploymentID, &s.OrgID, &s.Issuer, &s.Audience, &s.Epoch, &current, &head, &headHash, &anchor))
	must(c.QueryRowContext(ctx, `SELECT credential,subject,policy_sha256,credential_revision,peer_sha256 FROM issuer_sponsors`).Scan(&approved.ID, &approved.Subject, &approved.Policy, &approved.Revision, &approved.Peer))
	cfg.Sponsors = []Sponsor{approved}
	if s.Issuer != "https://issuer.example" || !s.valid() || current != 35 || head != 131072 || anchor != cfg.hash() {
		t.Fatal("mismatched interrupted fixture")
	}
	floor, e := cfg.floor()
	must(e)
	var n int
	must(c.QueryRowContext(ctx, "SELECT count(*) FROM issuer_events").Scan(&n))
	if n < 35 || n > 131072 {
		t.Fatal("bad retained count")
	}
	count("issuer_live_scope", 0)
	count("issuer_pages", 4096)
	count("issuer_fence", n-34)
	count("issuer_subject WHERE mapped", 1)
	count("issuer_subject WHERE NOT mapped AND resolve_attempts>0", 32)
	must(c.QueryRowContext(ctx, "SELECT operation_id FROM issuer_snapshot").Scan(&operation))
	t.Logf("cold restart records=%d fences=%d pages=4096 operation=%s floor_expiry=%s", n, n-34, operation, time.UnixMilli(floor.ValidUntil).UTC())
	var prefix []Event
	for i := range 2 {
		var raw []byte
		var page snapshot
		must(c.QueryRowContext(ctx, "SELECT content FROM issuer_pages WHERE operation_id=$1 AND page=$2", operation, i).Scan(&raw))
		must(transport.Decode(raw, &page))
		if len(page.Items) != 32 {
			t.Fatal("short first pages")
		}
		prefix = append(prefix, page.Items...)
	}
	prefix = prefix[:35]
	run := newRecoverySeries(*s, prefix, 4096)
	if run.head.Digest != headHash {
		t.Fatal("producer disagrees with durable head")
	}
	late := map[string]Entitlement{}
	f := disclosureFeed{synthetic: &synthetic{scope: *s, replay: run, resumeID: operation, rows: prefix}, approved: approved, terminal: true}
	for _, ev := range prefix[2:] {
		if ev.Scope != "generation" || ev.Subject == nil || ev.Group == nil || ev.Horizon <= nowMS() {
			t.Fatal("invalid or expired original generation")
		}
		f.revision = Entitlement{*ev.Subject, 1, *ev.Group, 0, true, 0, []Member{}}
		late[*ev.Subject] = f.revision
	}
	w := worker{&reader{scope: *s, client: &f, margin: 1000, start: time.Now()}, c, cfg}
	must(w.init(ctx))
	if err := w.cycle(ctx, false); !errors.Is(err, ErrGap) {
		t.Fatal("bypassed snapshot", err)
	}
	must(w.cycle(ctx, true))
	count("issuer_live_scope", 1)
	count("issuer_snapshot", 0)
	count("issuer_pages", 4096)
	count("issuer_events", 131072)
	count("issuer_fence WHERE scope='peer'", 1)
	count("issuer_fence WHERE scope='subject' AND reason='subject_suspended'", 131037)
	count("issuer_events e JOIN issuer_fence f USING(stream_id,subject,target,scope,reason,revision) WHERE e.scope='subject'", 131037)
	f.late = late
	var waitMS int64
	must(c.QueryRowContext(ctx, `SELECT greatest(0,ceil(extract(epoch FROM max(resolve_after)-clock_timestamp())*1000))::bigint FROM issuer_subject WHERE NOT mapped`).Scan(&waitMS))
	if waitMS > 30000 {
		t.Fatal("retry time exceeds bound")
	}
	time.Sleep(time.Duration(waitMS+1) * time.Millisecond)
	must(w.cycle(ctx, false))
	count("issuer_subject WHERE mapped", 33)
	count("issuer_scope WHERE cursor=acknowledged AND cursor=head_cursor AND NOT blocked AND NOT fault", 1)
	count("issuer_disclosure WHERE terminal", 1)
	count("issuer_live_sponsor", 0)
	t.Log("cold restart complete pages=4096 records=131072 terminal_subjects=131037 late_resolved=32")
}
