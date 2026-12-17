// postgres_test.go|management/server/issuerstate/postgres_test.go|rev 4.2.0

package issuerstate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/bitwisexornot/netbranch/shared/auth"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
)

var guestFixture = flag.Bool("issuer-guest-fixture", false, "use disposable guest database issuer_reader_fixture")
var issuerWriterDatabase = flag.String("issuer-writer-database", "issuer_reader_fixture", "disposable database for TestIssuerWriter; default issuer_reader_fixture")

const baseSchema = `
 CREATE TABLE authority_site(singleton bool,version int,issuer text,jwks_epoch bigint,jwks_sha256 text);
 CREATE TABLE authority_deployment(id bool,active bool,cli_stream uuid,dashboard_stream uuid,organization_id uuid,deployment_id uuid,config_digest text);
 CREATE TABLE accounts(id text PRIMARY KEY,network_serial bigint);
 CREATE TABLE users(id text,account_id text,blocked bool,pending_approval bool,is_service_user bool);
 CREATE TABLE authority_bindings(subject uuid,account_id text,user_id text,disabled bool,conflicted bool);
 CREATE TABLE authority_groups(account_id text,group_id text UNIQUE,label text);
 CREATE TABLE authority_leases(subject uuid,account_id text,peer_id text,peer_key text PRIMARY KEY,deadline timestamptz,dirty bool,withdrawn_at bigint,revision bigint);
 CREATE VIEW authority_live_peers AS SELECT peer_id,peer_key,account_id,deadline FROM authority_leases WHERE deadline>clock_timestamp();
 CREATE TABLE authority_notifications(account_id text PRIMARY KEY,revision bigint);
 CREATE TABLE authority_receipts(subject uuid,token_sha256 text,peer_key text,outcome text,resolved_at timestamptz);
 INSERT INTO accounts VALUES('account',1);
 INSERT INTO users VALUES('member','account',false,false,false);
`

type synthetic struct {
	scope         Scope
	revision      Entitlement
	rows          []Event
	lost          bool
	short         bool
	ack           string
	ackRecorded   int64
	ackMismatched bool
	failPage      int64
	resumeID      string
	replay        *recoverySeries
}

func (f *synthetic) push(e Event) {
	// The producer journal is immutable. Copy optional strings so updating a
	// later disclosure cannot retroactively mutate an old signed event.
	if e.Subject != nil {
		v := *e.Subject
		e.Subject = &v
	}
	if e.Group != nil {
		v := *e.Group
		e.Group = &v
	}
	e.ID = uuid.NewString()
	e.OperationID = uuid.NewString()
	e.Cursor = int64(len(f.rows) + 1)
	e.Previous = Zero
	if e.Cursor > 1 {
		e.Previous = f.rows[e.Cursor-2].Digest
	}
	e.Effective = nowMS() - 1
	if e.Scope == "peer" {
		e.Revision = e.Cursor
	}
	if e.Revision == 0 {
		e.Revision = 1
	}
	e.Digest = e.hash(f.scope)
	f.rows = append(f.rows, e)
}
func (f *synthetic) PostEvidence(ctx context.Context, path string, req []byte) ([]byte, transport.Evidence, error) {
	raw, e := f.post(ctx, path, req)
	return raw, transport.Evidence{Signature: strings.Repeat("A", 86), SigningSHA256: Zero, ClientSHA256: transport.SHA256([]byte("probe"))}, e
}
func (f *synthetic) post(_ context.Context, path string, req []byte) ([]byte, error) {
	var query struct {
		Scope
		Params json.RawMessage `json:"params"`
	}
	if transport.Decode(req, &query) != nil || query.Scope != f.scope {
		return nil, ErrInvalid
	}
	t := nowMS()
	last := f.head()
	cp := Checkpoint{last.Cursor, last.Digest, t, t + 14000}
	resp := reply{Scope: f.scope, Checkpoint: cp}
	switch path {
	case "/private/poll":
		var p struct {
			cursor
			Limit int `json:"limit"`
		}
		if transport.Decode(query.Params, &p) != nil || p.Limit != 64 {
			return nil, ErrInvalid
		}
		if f.replay != nil {
			if p.cursor != last {
				return nil, ErrGap
			}
			resp.Events = json.RawMessage("[]")
			break
		}
		end := len(f.rows)
		if f.short && int64(end) > p.Cursor {
			end--
			f.short = false
		}
		resp.Events, _ = json.Marshal(f.rows[p.Cursor:end])
	case "/private/ack":
		var a acknowledgment
		if transport.Decode(query.Params, &a) != nil || !validUUID(a.OperationID) {
			return nil, ErrInvalid
		}
		if f.lost {
			f.ack = a.OperationID
			f.lost = false
			return nil, ErrUnavailable
		}
		if f.ack != "" && f.ack != a.OperationID {
			return nil, ErrGap
		}
		instant := t
		if f.ackRecorded != 0 {
			instant = f.ackRecorded
			f.ack = a.OperationID
		} else {
			f.ack = ""
		}
		if f.ackMismatched {
			a.OperationID = uuid.NewString()
		}
		resp.Receipt, _ = json.Marshal(receipt{a, instant})
	case "/private/entitlements":
		resp.Entitlements, _ = json.Marshal(f.revision)
	case "/private/snapshot":
		var p struct {
			ID   string `json:"snapshot_id"`
			Page int64  `json:"page"`
		}
		pages := (cp.Cursor + 31) / 32
		if transport.Decode(query.Params, &p) != nil || p.Page < 0 || p.Page >= pages || f.resumeID != "" && p.ID != f.resumeID {
			return nil, ErrInvalid
		}
		if f.failPage > 0 && p.Page == f.failPage {
			f.failPage = 0
			f.resumeID = p.ID
			return nil, ErrUnavailable
		}
		if f.replay != nil {
			resp.Snapshot, _ = json.Marshal(f.replay.page(p.ID, p.Page))
			break
		}
		var final, chunk string
		var items []Event
		for i := int64(0); i < pages; i++ {
			group := f.rows[i*32 : min(int64(len(f.rows)), (i+1)*32)]
			var concat string
			for _, ev := range group {
				concat += ev.Digest
			}
			h := transport.SHA256([]byte(concat))
			if i == p.Page {
				chunk = h
				items = group
			}
			final += h
		}
		resp.Snapshot, _ = json.Marshal(snapshot{cursor{cp.Cursor, cp.Digest}, p.ID, p.Page, pages, chunk, transport.SHA256([]byte(final)), items})
	default:
		return nil, ErrInvalid
	}
	return json.Marshal(resp)
}

func TestIssuerWriter(t *testing.T) {
	if !*guestFixture {
		t.Skip("requires isolated issuer_reader_fixture in a Debian guest")
	}
	ctx := context.Background()
	if !regexp.MustCompile(`^issuer_[a-z0-9_]{1,48}_fixture$`).MatchString(*issuerWriterDatabase) {
		t.Fatal("disposable issuer database name required")
	}
	db, e := sql.Open("pgx", "user=postgres host=/var/run/postgresql dbname="+*issuerWriterDatabase+" sslmode=disable")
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
	source := uuid.NewString()
	var members []Member
	var joined string
	for i, label := range []string{"Engineering", "Operations"} {
		group := "reviewed-" + label
		member := Member{source, []string{"00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b"}[i], transport.SHA256([]byte(label))}
		exec("INSERT INTO authority_groups VALUES('account',$1,$2)", group, label)
		cfg.Mappings = append(cfg.Mappings, Mapping{"account", group, 7, member})
		members = append(members, member)
		joined += member.Connector + member.Resource + member.Label
	}
	floor := Floor{s, anchor, 0, Zero, 0, 9, keyset, nowMS() + 120000}
	save := func() {
		raw, _ := json.Marshal(floor)
		if e := os.WriteFile(cfg.FloorFile, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	save()
	u := auth.UserAuth{AuthorityVersion: 2, Issuer: s.Issuer, Subject: who, Audience: s.Audience, TokenID: uuid.NewString(), ExpiresAt: time.Now().Add(5 * time.Minute), SigningKeyID: "issuer-key"}
	corr := transport.Hash("netbranch", "token", s.Issuer, s.Audience, u.TokenID)
	digest := transport.Hash(domain, "entitlement", s.OrgID, who, "0", "0", "true", "")
	f := synthetic{scope: s, lost: true, revision: Entitlement{who, 1, digest, 0, true, 0, []Member{}}}
	f.push(Event{Scope: "generation", Reason: "issued", Subject: &who, Target: corr, Group: &digest, Complete: true, Horizon: u.ExpiresAt.UnixMilli()})
	tokens := []string{transport.SHA256([]byte("token a")), transport.SHA256([]byte("token b")), corr, transport.SHA256([]byte("token d"))}
	for i, token := range tokens {
		if i == 2 {
			continue
		}
		f.push(Event{Scope: "generation", Reason: "issued", Subject: &who, Target: token, Group: &digest, Complete: true, Horizon: u.ExpiresAt.UnixMilli()})
	}
	w := worker{&reader{scope: s, client: &f, margin: 1000, start: time.Now()}, c, cfg}
	if e = w.init(ctx); e != nil {
		t.Fatal("init", e)
	}
	if e = w.cycle(ctx, false); !errors.Is(e, ErrUnavailable) {
		t.Fatal("ambiguous acknowledgment", e)
	}
	if _, e = Current(ctx, c, s.Audience); e == nil {
		t.Fatal("admitted unacknowledged prefix")
	}
	// An untrusted time sample cannot convert a conflicting operation or
	// an impossible timestamp into a retry. A plausible future receipt only
	// pins the signed checkpoint. No lease or outbox receipt is available.
	f.ackRecorded = nowMS() + 3000
	f.ackMismatched = true
	if err := w.ack(ctx); !errors.Is(err, ErrGap) {
		t.Fatal("late wrong operation", err)
	}
	w.reader = &reader{scope: s, client: &f, margin: 1000, start: time.Now()}
	f.ackMismatched = false
	f.ackRecorded = nowMS() + 60000
	if err := w.ack(ctx); !errors.Is(err, ErrGap) {
		t.Fatal("impossible future receipt", err)
	}
	w.reader = &reader{scope: s, client: &f, margin: 1000, start: time.Now()}
	f.ackRecorded = nowMS() + 3000
	if err := w.cycle(ctx, false); !errors.Is(err, ErrUnavailable) {
		t.Fatal("future signed receipt", err)
	}
	var pending int
	if err := c.QueryRowContext(ctx, `SELECT count(*) FROM issuer_scope s JOIN issuer_outbox b USING(stream_id)
	 WHERE b.operation_id=$1 AND b.recorded_ms IS NULL AND b.receipt IS NULL AND s.acknowledged=0
	 AND s.blocked AND NOT s.fault AND s.issued_ms=$2`, f.ack, w.previous.Issued).Scan(&pending); err != nil || pending != 1 {
		t.Fatal("missing pending receipt", pending, err)
	}
	if _, err := Current(ctx, c, s.Audience); err == nil {
		t.Fatal("future receipt admitted")
	}
	time.Sleep(time.Duration(f.ackRecorded-nowMS()+1) * time.Millisecond)
	if e = w.cycle(ctx, false); e != nil {
		t.Fatal("retry", e)
	}
	f.ackRecorded = 0
	f.ack = ""
	if rev, err := CheckBearer(ctx, c, u); err != nil || rev != 1 {
		t.Fatal("correlated bearer", err)
	}
	var keys []string
	var peers []string
	oldKid := transport.SHA256([]byte("old-key"))
	for i, peerID := range []string{"a", "b", "c", "d"} {
		h := sha256.Sum256([]byte(peerID))
		keys = append(keys, base64.StdEncoding.EncodeToString(h[:]))
		peers = append(peers, transport.SHA256(append([]byte("netbranch/resource-peer\x00"), h[:]...)))
		kid := transport.SHA256([]byte("issuer-key"))
		if i == 3 {
			kid = oldKid
		}
		exec(`INSERT INTO authority_leases(subject,account_id,peer_id,peer_key,deadline,dirty,withdrawn_at,revision,issuer_stream_id,issuer_revision,issuer_token,issuer_signer,issuer_peer_sha256)
   VALUES($1,'account',$2,$3,clock_timestamp()+interval '2 minutes',false,0,1,$4,1,$5,$6,$7)`, who, peerID, keys[len(keys)-1], s.StreamID, tokens[i], kid, peers[i])
	}
	count := func(n int) {
		t.Helper()
		var observed int
		if e = c.QueryRowContext(ctx, "SELECT count(*) FROM authority_live_peers WHERE deadline>policy_deadline").Scan(&observed); e != nil || observed != n {
			t.Fatalf("got %d expected %d %v", observed, n, e)
		}
	}
	count(4)
	for _, reason := range []string{"grant_withdrawn", "registry_withdrawn"} {
		f.push(Event{Scope: "application", Reason: reason, Target: transport.SHA256([]byte(s.Audience))})
	}
	f.push(Event{Scope: "resource", Reason: "resource_withdrawn", Target: transport.SHA256([]byte(s.Audience))})
	if e = w.cycle(ctx, false); e != nil {
		t.Fatal("registry retirement", e)
	}
	count(4)
	f.push(Event{Scope: "application", Reason: "signer_withdrawn", Target: oldKid})
	if e = w.cycle(ctx, false); e != nil {
		t.Fatal("signer retirement", e)
	}
	count(3)
	if _, err := CheckBearer(ctx, c, u); err != nil {
		t.Fatal("unrelated signer blocked", err)
	}
	f.push(Event{Scope: "generation", Reason: "bearer_retired", Target: corr, Subject: &who, Horizon: u.ExpiresAt.UnixMilli(), Group: &digest})
	f.push(Event{Scope: "peer", Reason: "peer_withdrawn", Target: peers[2], Subject: &who, Horizon: u.ExpiresAt.UnixMilli(), Group: &corr})
	exec(`INSERT INTO authority_receipts(subject,token_sha256,peer_key,outcome) VALUES($1,$2,$3,'committed')`, who, corr, keys[2])
	// A validly framed but inconsistent tag must block the complete prefix.
	for _, mutate := range []func(*Event){
		func(x *Event) { x.Revision++ }, func(x *Event) { x.Target = peers[1] }, func(x *Event) { x.Horizon++ },
	} {
		tx, err := c.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = apply(ctx, tx, s, f.rows[len(f.rows)-2]); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		tag := f.rows[len(f.rows)-1]
		mutate(&tag)
		tag.Digest = tag.hash(s)
		err = apply(ctx, tx, s, tag)
		if tx.Rollback() != nil || !errors.Is(err, ErrGap) {
			t.Fatal("inconsistent logout tag", err)
		}
	}
	if e = w.cycle(ctx, false); e != nil {
		t.Fatal("bearer retirement", e)
	}
	if _, e = CheckBearer(ctx, c, u); e == nil {
		t.Fatal("retired bearer accepted")
	}
	count(2)
	// Closing a superseded token cannot tombstone a later grant on the same key.
	old := transport.SHA256([]byte("earlier issuance for b"))
	f.push(Event{Scope: "generation", Reason: "issued", Target: old, Subject: &who, Horizon: u.ExpiresAt.UnixMilli(), Group: &digest, Complete: true})
	exec(`INSERT INTO authority_receipts(subject,token_sha256,peer_key,outcome) VALUES($1,$2,$3,'committed')`, who, old, keys[1])
	f.push(Event{Scope: "generation", Reason: "rotated", Target: old, Subject: &who, Horizon: u.ExpiresAt.UnixMilli(), Group: &digest})
	f.push(Event{Scope: "peer", Reason: "peer_withdrawn", Target: peers[1], Subject: &who, Horizon: u.ExpiresAt.UnixMilli(), Group: &old})
	if e = w.cycle(ctx, false); e != nil {
		t.Fatal("late rotation", e)
	}
	count(2)
	var scoped bool
	if e = c.QueryRowContext(ctx, `SELECT (SELECT network_serial=3 FROM accounts WHERE id='account')
 AND (SELECT count(*)=2 FROM authority_leases WHERE deadline IS NULL AND dirty AND peer_id IN ('c','d'))
 AND (SELECT revision=3 FROM authority_notifications WHERE account_id='account')
 AND NOT EXISTS(SELECT FROM issuer_fence WHERE scope IN ('peer','application'))
 AND EXISTS(SELECT FROM issuer_fence WHERE scope='signer' AND reason='signer_withdrawn')`).Scan(&scoped); e != nil || !scoped {
		t.Fatal("target, serial, or retirement scope", e)
	}
	raw, _ := base64.StdEncoding.DecodeString(keys[0])
	target := transport.SHA256(append([]byte("netbranch/resource-peer\x00"), raw...))
	// A service withdrawal is confined to the service, even when its target
	// is the same enrolled CLI peer. A forged subject cannot select that peer.
	service := s
	service.StreamID = uuid.NewString()
	service.Audience = "netbranch-proxy-orders"
	exec(`INSERT INTO issuer_scope(stream_id,deployment_id,org_id,issuer,audience,epoch,cursor,digest,head_cursor,head_digest,issued_ms,expires_ms,deadline,acknowledged,blocked)
 VALUES($1,$2,$3,$4,$5,1,1,repeat('a',64),1,repeat('a',64),$6,$7,clock_timestamp()+interval '12 seconds',1,false)`, service.StreamID, service.DeploymentID, service.OrgID, service.Issuer, service.Audience, nowMS()-100, nowMS()+14000)
	exec("INSERT INTO issuer_subject(stream_id,subject,revision,digest,complete,mapped) VALUES($1,$2,1,$3,true,true)", service.StreamID, who, digest)
	if CheckPeer(ctx, c, service.Audience, target, who, 1) != nil {
		t.Fatal("current service proof")
	}
	exec("UPDATE authority_bindings SET conflicted=true")
	if CheckPeer(ctx, c, service.Audience, target, who, 1) == nil {
		t.Fatal("conflicted service proof")
	}
	exec("UPDATE authority_bindings SET conflicted=false")
	serviceFeed := synthetic{scope: service}
	serviceFeed.push(Event{Scope: "peer", Reason: "peer_withdrawn", Target: target, Subject: &who})
	withdraw := func(ev Event) error {
		tx, err := c.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if err := apply(ctx, tx, service, ev); err != nil {
			return err
		}
		return tx.Commit()
	}
	forged := serviceFeed.rows[0]
	forged.Subject = new(string)
	*forged.Subject = uuid.NewString()
	forged.Digest = forged.hash(service)
	if !errors.Is(withdraw(forged), ErrGap) {
		t.Fatal("unmapped subject")
	}
	if e = withdraw(serviceFeed.rows[0]); e != nil || CheckPeer(ctx, c, service.Audience, target, who, 1) == nil {
		t.Fatal("service withdrawal", e)
	}
	count(2)
	f.push(Event{Scope: "peer", Reason: "peer_withdrawn", Target: target, Subject: &who})
	if e = w.cycle(ctx, false); e != nil {
		t.Fatal("peer withdrawal", e)
	}
	count(1)
	var survivor string
	if e = c.QueryRowContext(ctx, "SELECT peer_id FROM authority_live_peers").Scan(&survivor); e != nil || survivor != "b" {
		t.Fatal("wrong survivor", e)
	}
	if e = w.close(true); e != nil {
		t.Fatal(e)
	}
	count(0)
	if err := w.transaction(ctx, func(tx *sql.Tx) error {
		return verifyRetainedProjection(ctx, tx, s)
	}); err != nil {
		t.Fatal("retained startup projection", err)
	}
	// A test database restored from mismatched table snapshots can still
	// have the correct stream cursor. It must fail the startup check
	// before the blocked reader is allowed to contact its normal feed.
	for _, corrupt := range []string{
		`DELETE FROM issuer_fence WHERE stream_id=$1 AND scope='peer'`,
		`UPDATE issuer_generation SET retired=false WHERE stream_id=$1 AND retired`,
		`DELETE FROM issuer_subject WHERE stream_id=$1`,
		`DELETE FROM issuer_outbox WHERE stream_id=$1`,
		`DELETE FROM issuer_events WHERE stream_id=$1 AND cursor=2`,
	} {
		tx, err := c.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, corrupt, s.StreamID); err != nil {
			t.Fatal(err)
		}
		err = verifyRetainedProjection(ctx, tx, s)
		if tx.Rollback() != nil || !errors.Is(err, ErrGap) {
			t.Fatalf("selective restore admitted: %s: %v", corrupt, err)
		}
	}
	// Recovery materialization may legitimately extend above the accepted
	// cursor, while the immutable snapshot operation remains present.
	// Emulate the durable state after one completed replay transaction,
	// leaving accepted cursor and outbox at their earlier checkpoint.
	partial := newRecoverySeries(s, f.rows, 2)
	pt, err := c.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	page := partial.page(uuid.NewString(), 0)
	if _, err = pt.ExecContext(ctx, `INSERT INTO issuer_snapshot(stream_id,operation_id) VALUES($1,$2)`, s.StreamID, page.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = pt.ExecContext(ctx, `UPDATE issuer_scope SET head_cursor=$1,head_digest=$2 WHERE stream_id=$3`, partial.head.Cursor, partial.head.Digest, s.StreamID); err != nil {
		t.Fatal(err)
	}
	// Select the first unapplied event in the snapshot, retaining exact
	// ordering and predecessor as the real materialization transaction.
	next := int64(len(f.rows))
	ev := partial.page(page.ID, next/32).Items[next%32]
	if err = apply(ctx, pt, s, ev); err != nil {
		t.Fatal(err)
	}
	if err = verifyRetainedProjection(ctx, pt, s); err != nil {
		t.Fatal("valid interrupted replay refused", err)
	}
	if _, err = pt.ExecContext(ctx, `DELETE FROM issuer_snapshot WHERE stream_id=$1`, s.StreamID); err != nil {
		t.Fatal(err)
	}
	if err = verifyRetainedProjection(ctx, pt, s); !errors.Is(err, ErrGap) || pt.Rollback() != nil {
		t.Fatal("partial replay accepted without its operation", err)
	}
	if e = w.cycle(ctx, true); e != nil {
		t.Fatal("consistent snapshot", e)
	}
	count(1)
	u.TokenID = uuid.NewString()
	u.IssuerGroups = []string{"Operations", "Engineering"}
	corr = transport.Hash("netbranch", "token", s.Issuer, s.Audience, u.TokenID)
	digest = transport.Hash(domain, "entitlement", s.OrgID, who, "7", "2", "true", joined)
	f.short = true // truncated signed poll forces a full prefix proof before publication
	f.revision = Entitlement{who, 2, digest, 7, true, 2, members}
	f.push(Event{Scope: "entitlement", Reason: "membership_changed", Revision: 2, Subject: &who, Target: who, Group: &digest, Complete: true})
	f.push(Event{Scope: "generation", Reason: "issued", Revision: 2, Subject: &who, Target: corr, Group: &digest, Complete: true, Horizon: u.ExpiresAt.UnixMilli()})
	if e = w.cycle(ctx, false); e != nil {
		t.Fatal("current entitlement", e)
	}
	// A newer valid entitlement supersedes the old subject projection.
	// Startup must not reject legitimate history after a policy change.
	if e = w.close(false); e != nil {
		t.Fatal(e)
	}
	if err := w.transaction(ctx, func(tx *sql.Tx) error {
		return verifyRetainedProjection(ctx, tx, s)
	}); err != nil {
		t.Fatal("superseded startup projection", err)
	}
	if e = w.cycle(ctx, false); e != nil {
		t.Fatal(e)
	}
	count(0)
	ids, e := Groups(ctx, c, u)
	if e != nil || len(ids) != 2 || ids[0] != "reviewed-Operations" || ids[1] != "reviewed-Engineering" {
		t.Fatal("immutable mapping", e)
	}
	u.IssuerGroups = []string{"Operations", "Operations"}
	if _, e := CheckBearer(ctx, c, u); e == nil {
		t.Fatal("duplicate labels")
	}
	u.IssuerGroups = []string{"Engineering", "Operations"}
	u.IssuerRevision = 1
	if _, e := CheckBearer(ctx, c, u); e == nil {
		t.Fatal("prior revision")
	}
	u.IssuerRevision = 2
	exec("UPDATE authority_groups SET label='Replaced' WHERE group_id='reviewed-Operations'")
	if _, e := CheckBearer(ctx, c, u); e == nil {
		t.Fatal("renamed group")
	}
	exec("UPDATE authority_groups SET label='Operations' WHERE group_id='reviewed-Operations'")
	f.push(Event{Scope: "subject", Reason: "subject_suspended", Revision: 3, Subject: &who, Target: who})
	if e = w.cycle(ctx, false); e != nil {
		t.Fatal("suspend", e)
	}
	if _, e := CheckBearer(ctx, c, u); e == nil {
		t.Fatal("suspended subject admitted")
	}
	floor.MinimumCursor = 3
	floor.MinimumDigest = strings.Repeat("a", 64)
	save()
	if e = w.cycle(ctx, false); !errors.Is(e, ErrDenied) {
		t.Fatal("stale restore", e)
	}
	if e = w.close(false); e != nil {
		t.Fatal(e)
	}
	count(0)
}

func TestScopedPeerDiscriminator(t *testing.T) {
	s := sample()
	who := uuid.NewString()
	corr := transport.SHA256([]byte("sample-correlation"))
	f := synthetic{scope: s}
	f.push(Event{Scope: "peer", Reason: "peer_withdrawn", Target: transport.SHA256([]byte("sample-peer")), Subject: &who, Horizon: nowMS() + 5000, Group: &corr})
	ev := f.rows[0]
	valid := func(want bool) {
		t.Helper()
		ev.Digest = ev.hash(s)
		if ev.valid(s, Checkpoint{Issued: nowMS()}) != want {
			t.Fatal("incorrect scoped peer discrimination")
		}
	}
	valid(true)
	ev.Complete = true
	valid(false)
	ev.Complete = false
	ev.Horizon = 0
	valid(false)
	ev.Group = nil
	valid(true)
	ev.Horizon = nowMS()
	valid(false)
	ev.Group = &corr
	s.Audience = "netbranch-dashboard"
	valid(false)
}
