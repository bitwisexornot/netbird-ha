// sponsor_test.go|management/server/issuerstate/sponsor_test.go|rev 4.1.0
package issuerstate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/google/uuid"
)

type disclosureFeed struct {
	*synthetic
	approved           Sponsor
	late               map[string]Entitlement
	badNonce, terminal bool
}

func (f *disclosureFeed) PostEvidence(ctx context.Context, path string, raw []byte) ([]byte, transport.Evidence, error) {
	if path == "/private/entitlements" {
		var q struct {
			Params struct {
				Subject string `json:"subject"`
			} `json:"params"`
		}
		if json.Unmarshal(raw, &q) != nil {
			return nil, transport.Evidence{}, ErrInvalid
		}
		if entitlement, ok := f.late[q.Params.Subject]; ok {
			copyFeed := *f.synthetic
			copyFeed.revision = entitlement
			return copyFeed.PostEvidence(ctx, path, raw)
		}
		if q.Params.Subject != f.revision.Subject {
			return nil, transport.Evidence{}, transport.ErrRefused
		}
	}
	if path != "/private/sponsor" {
		return f.synthetic.PostEvidence(ctx, path, raw)
	}
	var req struct {
		Scope
		Params sponsorRequest `json:"params"`
	}
	scope := f.scope
	scope.Protocol = 2
	if transport.Decode(raw, &req) != nil || req.Scope != scope || req.Params.ID != f.approved.ID || req.Params.Policy != f.approved.Policy || !transport.Digest(req.Params.Nonce) {
		return nil, transport.Evidence{}, ErrInvalid
	}
	last := f.head()
	now := nowMS()
	d := disclosure{Scope: scope, Sponsor: f.approved, Nonce: req.Params.Nonce, SubjectRevision: 1, RetirementRevision: 1, Active: true, Issued: now, Expires: now + 14000,
		cursor: cursor{last.Cursor, last.Digest}, Entitlement: &f.revision}
	if f.badNonce {
		d.Nonce = Zero
	}
	if f.terminal {
		d.Active = false
		d.Terminal = true
		d.RetirementRevision = 1
		d.Entitlement = nil
	}
	body, err := json.Marshal(d)
	return body, transport.Evidence{Signature: strings.Repeat("A", 86), SigningSHA256: Zero, ClientSHA256: transport.SHA256([]byte("probe"))}, err
}
func TestSponsoredAuthority(t *testing.T) {
	if !*guestFixture {
		t.Skip("requires isolated issuer_reader_fixture in a Debian guest")
	}
	lifetimeMS := int64(120000)
	if *recoveryPages != 0 {
		if *recoveryPages < 2 || *recoveryPages > 4096 {
			t.Fatal("invalid page count")
		}
		lifetimeMS = time.Hour.Milliseconds()
	}
	ctx := context.Background()
	db, e := sql.Open("pgx", "user=postgres host=/var/run/postgresql dbname=issuer_reader_fixture sslmode=disable")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	c, e := db.Conn(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, e := c.ExecContext(ctx, q, args...); e != nil {
			t.Fatal(e)
		}
	}
	schema := "case_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	exec("CREATE SCHEMA " + schema)
	defer exec("DROP SCHEMA " + schema + " CASCADE")
	exec("SET search_path TO " + schema)
	exec(baseSchema + Schema)
	s := sample()
	keyset := transport.SHA256([]byte("generation"))
	anchor := transport.SHA256([]byte("deployment"))
	who := uuid.NewString()
	exec("INSERT INTO authority_site VALUES(true,2,$1,9,$2)", s.Issuer, keyset)
	exec("INSERT INTO authority_deployment VALUES(true,true,$1,NULL,$2,$3,$4)", s.StreamID, s.OrgID, s.DeploymentID, anchor)
	exec("INSERT INTO authority_bindings VALUES($1,'account','member',false,false)", who)
	d, e := os.MkdirTemp("/var/lib/postgresql", "issuer-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(d)
	cfg := Config{Scope: s, FloorFile: filepath.Join(d, "floor.json"), UncertaintyMS: 1000}
	cfg.Transport.ClientSHA256 = transport.SHA256([]byte("probe"))
	floor := Floor{s, anchor, 0, Zero, 0, 9, keyset, nowMS() + lifetimeMS}
	save := func() {
		raw, _ := json.Marshal(floor)
		if e := os.WriteFile(cfg.FloorFile, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	save()
	count := func(rel string, want int) {
		t.Helper()
		var n int
		if err := c.QueryRowContext(ctx, "SELECT count(*) FROM "+rel).Scan(&n); err != nil || want != n {
			t.Fatalf("%s got %d expected %d %v", rel, n, want, err)
		}
	}
	peer := transport.SHA256([]byte("machine"))
	digest := transport.Hash(domain, "entitlement", s.OrgID, who, "0", "0", "true", "")
	f := disclosureFeed{synthetic: &synthetic{scope: s, revision: Entitlement{who, 1, digest, 0, true, 0, []Member{}}},
		approved: Sponsor{ID: uuid.NewString(), Subject: who, Policy: transport.SHA256([]byte("policy")), Revision: 1, Peer: &peer}}
	f.push(Event{Scope: "application", Reason: "commissioned", Target: s.StreamID})
	w := worker{&reader{scope: s, client: &f, margin: 1000, start: time.Now()}, c, cfg}
	if e = w.init(ctx); e != nil {
		t.Fatal(e)
	}
	w.cfg.Sponsors = []Sponsor{f.approved}
	if e = w.enroll(ctx, true); e != nil {
		t.Fatal("enrollment", e)
	}
	if e = w.init(ctx); e != nil {
		t.Fatal("unchanged enrollment", e)
	}
	cycle := func() {
		t.Helper()
		if err := w.cycle(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	cycle()
	count("issuer_live_sponsor", 1)
	count("issuer_generation", 0)
	count("issuer_subject", 0)
	f.badNonce = true
	cycle()
	count("issuer_live_sponsor", 0)
	f.badNonce = false
	cycle()
	count("issuer_live_sponsor", 1)
	// Known, reviewed destination before any lease, grant or peer exists.
	f.push(Event{Scope: "peer", Reason: "peer_withdrawn", Target: peer, Subject: &who})
	cycle()
	count("issuer_fence WHERE scope='peer'", 1)
	count("issuer_live_sponsor", 0)
	f.terminal = true
	cycle()
	count("issuer_disclosure WHERE terminal", 1)
	f.terminal = false
	if err := w.cycle(ctx, false); !errors.Is(err, ErrGap) {
		t.Fatal("resurrection attempt", err)
	}
	count("issuer_live_sponsor", 0)
	f.terminal = true
	// Every one of the first 32 directory requests is refused. The 33rd
	// subject is eligible and must make progress on the next turn.
	late := make(map[string]Entitlement)
	subjects := make([]string, 33)
	for i := range subjects {
		subjects[i] = uuid.NewString()
	}
	sort.Strings(subjects)
	for _, id := range subjects {
		hash := transport.Hash(domain, "entitlement", s.OrgID, id, "0", "0", "true", "")
		f.push(Event{Scope: "generation", Reason: "issued", Subject: &id, Target: transport.SHA256([]byte(id)), Group: &hash, Complete: true, Horizon: nowMS() + lifetimeMS})
		f.revision = Entitlement{id, 1, hash, 0, true, 0, []Member{}}
		late[id] = f.revision
	}
	cycle()
	count("issuer_subject WHERE mapped", 0)
	cycle()
	count("issuer_subject WHERE mapped", 1)
	count("issuer_subject WHERE resolve_attempts>0 AND NOT mapped", 32)
	// No partial publication if the second page is lost. Restart the worker
	// and require the original snapshot UUID and the same immutable manifest.
	if *recoveryPages != 0 {
		f.replay = newRecoverySeries(s, f.rows, *recoveryPages)
	}
	f.failPage = 1
	if err := w.cycle(ctx, true); !errors.Is(err, ErrUnavailable) {
		t.Fatal("lost page", err)
	}
	count("issuer_live_scope", 0)
	count("issuer_snapshot", 1)
	count("issuer_pages", 1)
	w.reader = &reader{scope: s, client: &f, margin: 1000, start: time.Now()}
	if err := w.cycle(ctx, false); !errors.Is(err, ErrGap) {
		t.Fatal("bypassed snapshot", err)
	}
	if err := w.cycle(ctx, true); err != nil {
		t.Fatal("snapshot resume", err)
	}
	count("issuer_live_scope", 1)
	count("issuer_snapshot", 0)
	count("issuer_pages", max(2, *recoveryPages))
	count("issuer_fence WHERE scope='peer'", 1)
	// Wait for actual backoff on the first 32 refused subjects. A restarted
	// worker must map them without skipping or replaying terminal effects.
	f.late = late
	var waitMS int64
	if err := c.QueryRowContext(ctx, `SELECT greatest(0,ceil(extract(epoch FROM max(resolve_after)-clock_timestamp())*1000))::bigint FROM issuer_subject WHERE NOT mapped`).Scan(&waitMS); err != nil || waitMS > 30000 {
		t.Fatal("retry timing", waitMS, err)
	}
	time.Sleep(time.Duration(waitMS+1) * time.Millisecond)
	cycle()
	count("issuer_subject WHERE mapped", 33)
	count("issuer_fence WHERE scope='peer'", 1)
	count("issuer_events", int(f.head().Cursor))
	count("issuer_scope WHERE cursor=acknowledged AND cursor=head_cursor AND NOT blocked AND NOT fault", 1)
	if f.replay != nil {
		tail := int(f.head().Cursor) - len(f.rows)
		count("issuer_fence WHERE scope='subject' AND reason='subject_suspended'", tail)
		count("issuer_events e JOIN issuer_fence f USING (stream_id,subject,target,scope,reason,revision) WHERE e.scope='subject'", tail)
		t.Logf("complete pages=%d records=%d terminal_subjects=%d late_resolved=32", *recoveryPages, f.head().Cursor, tail)
		return
	}
	f.push(Event{Scope: "peer", Reason: "peer_withdrawn", Target: transport.SHA256([]byte("unknown")), Subject: &who})
	if err := w.cycle(ctx, false); !errors.Is(err, ErrGap) {
		t.Fatal("unowned target", err)
	}
	count("issuer_fence WHERE scope='peer'", 1)
}
