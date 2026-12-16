// policy_test.go|management/server/resourcegate/policy_test.go|rev 4.0.0
package resourcegate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/netbirdio/netbird/management/server/deployment"
	pb "github.com/netbirdio/netbird/shared/management/proto"
)

func fixture(t *testing.T) (*Manager, Policy, *pb.ResourceIntent, *pb.ResourceProof, string) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UnixMilli()
	listener, _, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	p := Policy{ListenerAddress: "100.89.0.9:8443", ListenerDevice: "wt0", ListenerKey: base64.StdEncoding.EncodeToString(listener), Mode: "resource", Account: "a", Service: "s", Proxy: "proxy", Cluster: "proxy.example.test", ProxyTokenID: "registered",
		ClientLeaf: deployment.SHA([]byte("caller")), ManagementKey: hex.EncodeToString(pub), Origin: "https://api.example.test:8443",
		Deployment: uuid.NewString(), Org: uuid.NewString(), Resource: uuid.NewString(), Stream: uuid.NewString(), Epoch: 1,
		Issuer: "https://auth.example", DecisionKey: deployment.SHA([]byte("decision")), ReceiptKey: deployment.SHA([]byte("receipt")), Audience: "netbird-proxy-sales", Revision: 17, Until: now + 60000, BackendIP: "10.22.5.9", BackendPrefixes: []string{"10.22.5.0/24"}, BackendPlan: deployment.SHA([]byte("10.22.5.0/24\n")), BackendPort: 8443, SAN: "app.example.test", Leaf: deployment.SHA([]byte("server")),
		Routes: []Route{{"POST", "/api/v2/dispatch"}}}
	if e = p.Validate(); e != nil {
		t.Fatal(e)
	}
	peer := base64.StdEncoding.EncodeToString(pub)
	hash, e := PeerHash(peer)
	if e != nil || hash != deployment.SHA(append([]byte("netbird-ha/v1/resource-peer\x00"), pub...)) {
		t.Fatal("peer binding")
	}
	i := &pb.ResourceIntent{Phase: pb.ResourceIntent_RESERVE, PolicySha256: p.Digest(), OperationId: uuid.NewString(), ProxyId: p.Proxy, Cluster: p.Cluster, AccountId: p.Account, ServiceId: p.Service, ResourceId: p.Resource, TunnelIp: "100.89.0.14", PeerSha256: hash, Origin: p.Origin,
		Method: "POST", Path: p.Routes[0].Path, BodyBytes: 2, BodySha256: deployment.SHA([]byte("{}")), BackendLeafSha256: p.Leaf, ClientLeafSha256: p.ClientLeaf, Subject: uuid.NewString(), CompactSha256: deployment.SHA([]byte("compact")), PolicyRevision: p.Revision}
	g := &pb.ResourceProof{OperationId: i.OperationId, IssuedMs: now, ExpiresMs: now + 4900, Revision: 15, Cursor: 30, Digest: deployment.SHA([]byte("head"))}
	m := &Manager{signers: map[enrollmentKey]signer{{p.Proxy, p.Service}: {p, key}}}
	g.Signature = ed25519.Sign(key, p.transcript(i, g))
	g.ProofSha256 = deployment.SHA(g.Signature)
	return m, p, i, g, peer
}

func TestSignedResource(t *testing.T) {
	m, p, i, g, _ := fixture(t)
	if _, e := m.Policy(i, "another-token"); e == nil {
		t.Fatal("wrong node")
	}
	if _, e := m.Policy(i, p.ProxyTokenID); e != nil {
		t.Fatal(e)
	}
	b, e := p.request(i, g, "compact")
	if e != nil {
		t.Fatal(e)
	}
	var obj map[string]any
	if json.Unmarshal(b, &obj) != nil || obj["access_token"] != "compact" || obj["management_key"] != base64.RawURLEncoding.EncodeToString(p.PublicKey()) || obj["management_signature"] != base64.RawURLEncoding.EncodeToString(g.Signature) || len(obj) != 29 {
		t.Fatalf("incorrect decision packet, %d fields", len(obj))
	}
	if _, e = p.request(i, g, "wrong"); e == nil {
		t.Fatal("token substitution")
	}
	for _, field := range []*string{&i.Method, &i.PolicySha256, &i.Path, &i.Cluster, &i.ProxyId, &i.TunnelIp, &i.PeerSha256, &i.ResourceId, &i.Subject, &i.BodySha256, &i.ClientLeafSha256, &g.Digest} {
		original := *field
		*field = deployment.SHA([]byte(original))
		if p.Verify(i, g, time.Now().UnixMilli()) {
			t.Fatal("accepted changed intent")
		}
		*field = original
	}
	d := Decision{Protocol: 1, ID: uuid.NewString(), Operation: i.OperationId, Allowed: true, Expires: g.ExpiresMs, Revision: g.Revision, PolicyRevision: p.Revision, Evidence: p.ownerDigest(i, g)}
	wire, _ := json.Marshal(d)
	if _, e = p.accept(wire, i, g); e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{
		bytes.Replace(wire, []byte(`"recovered":false`), []byte(`"recovered":true`), 1),
		bytes.Replace(wire, []byte(`"recovered":false,`), nil, 1),
		bytes.Replace(wire, []byte(`"allowed":true`), []byte(`"allowed":false,"allowed":true`), 1),
		bytes.Replace(wire, []byte(i.OperationId), []byte(uuid.NewString()), 1),
		bytes.Replace(wire, []byte(`"revision":15`), []byte(`"revision":13`), 1),
		append(wire, []byte("{}")...),
	} {
		if _, e = p.accept(bad, i, g); e == nil {
			t.Fatal("accepted invalid decision")
		}
	}
	if p.Verify(i, g, g.ExpiresMs) {
		t.Fatal("expired proof")
	}
}

func TestPolicyScope(t *testing.T) {
	_, p, _, _, _ := fixture(t)
	q := p
	q.Issuer += "/tenant"
	if q.Validate() == nil {
		t.Fatal("path-bearing issuer")
	}
	q = p
	q.Audience = "netbird-proxy-sales-team"
	if q.Validate() == nil {
		t.Fatal("audience without a matching reader name")
	}
	for _, route := range []string{"/a//x", "/a.", "/../", "/a/%2e", "/.a", "/a?", "/a\\b", "/session", "/private/v1/decide"} {
		q := p
		q.Routes = []Route{{"POST", route}}
		if q.Validate() == nil {
			t.Fatalf("accepted %q", route)
		}
	}
	for _, host := range []string{"127.0.0.1", "10.0.0.0", "10.240.1.1", "::1", "100.78.1.1", "198.51.100.15"} {
		q := p
		q.BackendIP = host
		if q.Validate() == nil {
			t.Fatalf("accepted %q", host)
		}
	}
	for _, origin := range []string{"http://example.org", "https://example.org/", "https://example.org:443", "https://EXAMPLE.ORG", "https://x@example.com"} {
		q := p
		q.Origin = origin
		if q.Validate() == nil {
			t.Fatalf("accepted %q", origin)
		}
	}
}

//go:embed resource_dispatch.sql
var schema string

//go:embed resource_evidence.sql
var evidenceSQL string

//go:embed resource_recovery.sql
var recoverySQL string

var pg = flag.Bool("resource-local-pg", false, "use an isolated disposable PostgreSQL database named nbha_resource_v3_test")

func TestDurableResource(t *testing.T) {
	if !*pg {
		t.Skip("requires disposable PostgreSQL guest")
	}
	db, e := sql.Open("pgx", "host=/var/run/postgresql dbname=nbha_resource_v3_test sslmode=disable")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	// This fixture is an isolated schema in a disposable guest database.
	if _, e = db.Exec(schema); e != nil || journalReady(db) {
		t.Fatalf("old journal readiness: %v", e)
	}
	if _, e = db.Exec(evidenceSQL); e != nil || journalReady(db) {
		t.Fatalf("partial upgrade readiness: %v", e)
	}
	if _, e = db.Exec(recoverySQL); e != nil || !journalReady(db) {
		t.Fatalf("upgraded journal readiness: %v", e)
	}
	if _, e = db.Exec(`CREATE TABLE authority_leases(subject uuid, peer_id text,peer_key text);
 CREATE TABLE authority_live_peers(peer_id text,peer_key text,account_id text,policy_deadline timestamptz);`); e != nil {
		t.Fatal(e)
	}
	testDecisionJournal(t, db)
	m, p, i, _, peer := fixture(t)
	m.db = db
	if _, e = db.Exec(`INSERT INTO authority_leases VALUES($1,'peer',$2)`, i.Subject, peer); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`INSERT INTO authority_live_peers VALUES('peer',$1,$2,now()+interval '60 seconds')`, peer, p.Account); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`INSERT INTO authority_leases VALUES($1,'listener',$2)`, uuid.NewString(), p.ListenerKey); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`INSERT INTO authority_live_peers VALUES('listener',$1,$2,now()+interval '60 seconds')`, p.ListenerKey, p.Account); e != nil {
		t.Fatal(e)
	}
	p.Mode, p.Stream, p.Epoch, p.Audience = "private", "", 0, ""
	p.DecisionKey = ""
	key, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p.ReceiptKey = hex.EncodeToString(key)
	i.Subject, i.CompactSha256 = "", ""
	i.PolicySha256 = p.Digest()
	if e = p.Validate(); e != nil {
		t.Fatal(e)
	}
	k := enrollmentKey{p.Proxy, p.Service}
	m.signers[k] = signer{p, m.signers[k].key}
	lease := time.Now().Add(30 * time.Second)
	call := func() (*pb.ResourceProof, error) {
		return m.Apply(context.Background(), i, p.ProxyTokenID, peer, lease)
	}
	g, e := call()
	if e != nil || !p.Verify(i, g, time.Now().UnixMilli()) {
		t.Fatalf("initial reserve rejected: %v", e)
	}
	if again, err := call(); err != nil || !bytes.Equal(again.Signature, g.Signature) || again.IssuedMs != g.IssuedMs || again.ExpiresMs != g.ExpiresMs {
		t.Fatal("retry lost original reservation")
	}
	i.ProofSha256 = deployment.SHA([]byte("wrong-proof"))
	if _, err := call(); err == nil {
		t.Fatal("wrong reservation proof")
	}
	i.ProofSha256 = g.ProofSha256
	if again, err := call(); err != nil || !bytes.Equal(again.Signature, g.Signature) {
		t.Fatal("explicit proof recovery")
	}
	i.ProofSha256 = ""
	i.BodySha256 = deployment.SHA([]byte("[]"))
	if _, err := call(); err == nil {
		t.Fatal("changed reservation intent")
	}
	i.BodySha256 = deployment.SHA([]byte("{}"))
	i.Phase = pb.ResourceIntent_DISPATCH
	i.ProofSha256 = g.ProofSha256
	i.BodySha256 = deployment.SHA([]byte("[]"))
	if _, e = call(); e == nil {
		t.Fatal("changed dispatch")
	}
	i.BodySha256 = deployment.SHA([]byte("{}"))
	// The dispatch is shorter than the original reservation. Subsequent lease
	// renewal cannot extend this operation or its historical readback.
	lease = time.UnixMilli(g.ExpiresMs - 100)
	type attempt struct {
		actor int
		won   bool
	}
	outcomes := make(chan attempt, 2)
	for actor := range 2 {
		go func() { _, e := call(); outcomes <- attempt{actor, e == nil} }()
	}
	results := make([]attempt, 0, 2)
	for range 2 {
		select {
		case r := <-outcomes:
			results = append(results, r)
		case <-time.After(10 * time.Second):
			t.Fatal("dispatch contention stalled")
		}
	}
	if results[0].actor == results[1].actor || results[0].won == results[1].won {
		t.Fatal("exactly one replica must win")
	}
	if _, e = call(); e == nil {
		t.Fatal("duplicate dispatch")
	}
	lease = time.Now().Add(30 * time.Second)
	i.Phase = pb.ResourceIntent_OBSERVED
	i.ObservedStatus = 201
	if _, e = call(); e == nil {
		t.Fatal("accepted unsigned receipt")
	}
	prefix := uuid.NewString() + ".committed.201"
	msg := "netbird-ha/application-receipt/1\n" + BackendOperation(p.Deployment, p.Resource, i.OperationId) + "\n" + intentDigest(i) + "\n" + prefix + "\n"
	i.ApplicationReceipt = prefix + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(msg)))
	if _, e = call(); e != nil {
		t.Fatal(e)
	}
	if seen, err := call(); err != nil || seen.ExpiresMs != g.ExpiresMs-100 {
		t.Fatal("exact observation readback extended deadline")
	}
	if _, err := db.Exec(`UPDATE resource_dispatch SET phase_until_ms=management_issued_ms+1 WHERE operation_id=$1`, i.OperationId); err != nil {
		t.Fatal(err)
	}
	if _, err := call(); err == nil {
		t.Fatal("accepted expired observation")
	}
	if _, e = db.Exec(`DELETE FROM authority_live_peers WHERE peer_id='listener'`); e != nil {
		t.Fatal(e)
	}
	i.Phase = pb.ResourceIntent_RESERVE
	i.OperationId = uuid.NewString()
	i.ObservedStatus = 0
	i.ApplicationReceipt = ""
	i.ProofSha256 = ""
	if _, e = call(); e == nil {
		t.Fatal("withdrawn listener authorized")
	}
	var count int
	if e = db.QueryRow(`SELECT count(*) FROM resource_dispatch WHERE phase='observed' AND observed_status=201`).Scan(&count); e != nil || count != 1 {
		t.Fatalf("evidence: %v %d", e, count)
	}
}

func TestResourceIsolation(t *testing.T) {
	_, p, _, _, _ := fixture(t)
	q := p
	q.Origin = "https://x.example.test:8443"
	q.Audience = "netbird-proxy-service2"
	q.Resource = uuid.NewString()
	q.Stream = uuid.NewString()
	q.Service = "reports"
	q.Leaf = deployment.SHA([]byte("reports"))
	q.BackendIP = "10.22.5.11"
	q.ClientLeaf = deployment.SHA([]byte("reports-reader"))
	q.DecisionKey = deployment.SHA([]byte("reports-owner"))
	q.ReceiptKey = deployment.SHA([]byte("reports-receipt"))
	q.ManagementKey = deployment.SHA([]byte("reports-signer"))
	if !ValidSet([]Policy{p, q}) {
		t.Fatal("separate policies rejected")
	}
	for _, pair := range []struct {
		field *string
		other string
	}{
		{&q.Origin, p.Origin}, {&q.Audience, p.Audience}, {&q.Stream, p.Stream}, {&q.Service, p.Service}, {&q.Leaf, p.Leaf},
		{&q.ClientLeaf, p.Leaf}, {&q.ManagementKey, p.ReceiptKey}, {&q.DecisionKey, p.DecisionKey}, {&q.ReceiptKey, ""},
	} {
		old := *pair.field
		*pair.field = pair.other
		if ValidSet([]Policy{p, q}) {
			t.Fatal("scope collision")
		}
		*pair.field = old
	}
}
func TestOwnerStatus(t *testing.T) {
	_, p, i, _, _ := fixture(t)
	q := StatusRequest{OwnerQuery: OwnerQuery{p.Deployment, p.Org, p.Resource, p.Stream, i.OperationId, deployment.SHA([]byte("op"))}, Protocol: 2, Nonce: deployment.SHA([]byte("nonce"))}
	s := OwnerStatus{q, uuid.NewString(), 1, 12, deployment.SHA([]byte("evidence")), "approved", 2000, 6000}
	b, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	if got, err := parseStatus(b, q, 2020); err != nil || got != s {
		t.Fatal("valid disposition refused")
	}
	for _, now := range []int64{1999, 6000, 6001} {
		if _, err := parseStatus(b, q, now); err == nil {
			t.Fatal("status outside validity")
		}
	}
	for _, field := range []*string{&q.Nonce, &q.Stream, &q.Operation, &q.Deployment, &q.Resource, &q.Request, &q.Organization} {
		old := *field
		*field = "changed"
		if _, err := parseStatus(b, q, 2500); err == nil {
			t.Fatal("unrelated disposition")
		}
		*field = old
	}
}

// Exercise producer signature and PostgreSQL commitment independently of
// the separate enrolled-feed tests. This case starts after identity checks.
func testDecisionJournal(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := context.Background()
	m, p, i, g, _ := fixture(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p.DecisionKey = hex.EncodeToString(pub)
	p.Routes = []Route{{"GET", "/v1/report"}}
	i.Method, i.Path = "GET", "/v1/report"
	i.BodyBytes, i.BodySha256 = 0, deployment.SHA(nil)
	i.PolicySha256 = p.Digest()
	attrs := p.fields(i, g)
	attrs["compact_sha256"] = i.CompactSha256
	attrs["management_key_sha256"] = deployment.SHA(p.PublicKey())
	b, err := json.Marshal(attrs)
	if err != nil {
		t.Fatal(err)
	}
	var commitment string
	if e := db.QueryRow("SELECT encode(sha256(convert_to('wave-resource/v1:' || $1::text || ':' || $2::jsonb::text,'UTF8')),'hex')", p.ClientLeaf, string(b)).Scan(&commitment); e != nil || p.ownerDigest(i, g) != commitment {
		t.Fatalf("canonical digest %v", e)
	}
	advance := func() bool {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		if !m.transition(ctx, tx, i, g, p) {
			if e = tx.Rollback(); e != nil {
				t.Fatal(e)
			}
			return false
		}
		if e = tx.Commit(); e != nil {
			t.Fatal(e)
		}
		return true
	}
	if !advance() {
		t.Fatal("reserve")
	}
	d := Decision{Protocol: 1, ID: uuid.NewString(), Operation: i.OperationId, Allowed: true, Expires: g.ExpiresMs, Revision: g.Revision, PolicyRevision: p.Revision, Evidence: commitment}
	raw, _ := json.Marshal(d)
	raw = append(raw, '\n')
	i.DecisionReply = raw
	i.DecisionRequestSha256 = deployment.SHA([]byte("wire bytes"))
	i.DecisionSha256 = commitment
	i.ProofSha256 = g.ProofSha256
	i.Phase = pb.ResourceIntent_DISPATCH
	sign := func() {
		s := "WAVE-EXCHANGE/1\n/private/v1/decide\n" + p.ClientLeaf + "\n" + i.DecisionRequestSha256 + "\n" + deployment.SHA(i.DecisionReply) + "\n"
		i.DecisionSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(s)))
	}
	sign()
	i.DecisionRequestSha256 = deployment.SHA([]byte("substituted"))
	if advance() {
		t.Fatal("substituted request accepted")
	}
	i.DecisionRequestSha256 = deployment.SHA([]byte("wire bytes"))
	original := i.DecisionReply
	i.DecisionReply = bytes.Replace(original, []byte(commitment), []byte(deployment.SHA(nil)), 1)
	sign()
	if advance() {
		t.Fatal("unrelated owner decision")
	}
	i.DecisionReply = original
	sign()
	if !advance() {
		t.Fatal("dispatch")
	}
	i.Phase = pb.ResourceIntent_OBSERVED
	i.ObservedStatus = 200
	if !advance() {
		t.Fatal("first observation")
	}
	if !advance() {
		t.Fatal("exact observation recovery")
	}
	var count int
	if e := db.QueryRow("SELECT count(*) FROM resource_dispatch WHERE decision_id=$1 AND owner_request_sha256=$2 AND decision_reply_sha256=$3 AND decision_request_sha256=$4", d.ID, commitment, deployment.SHA(original), i.DecisionRequestSha256).Scan(&count); e != nil || count != 1 {
		t.Fatal("signed outcome not retained")
	}
}

func TestReviewedNetworks(t *testing.T) {
	_, p, _, _, _ := fixture(t)
	for _, sample := range []struct {
		host, plan string
		ok         bool
	}{
		{"100.64.1.10", "100.64.0.0/10", true},
		{"10.240.0.11", "10.240.0.0/20", true},
		{"10.240.0.11", "10.240.0.0/24", true},
		{"10.240.0.11", "10.240.0.0/16", false},
		{"10.240.0.11", "10.0.0.0/8", false},
		{"100.64.1.10", "100.0.0.0/8", false},
		{"10.22.5.9", "10.22.5.9/24", false},
		{"10.22.5.9", "10.22.5.0/24 10.22.5.0/24", false},
		{"10.22.5.9", "10.22.5.0/24 10.22.5.0/25", false},
		{"10.22.5.9", "10.22.6.0/24 10.22.5.0/24", false},
		{"10.22.5.9", "10.22.5.0/24 10.22.6.0/24", true},
		{"10.22.5.9", "10.22.6.0/24", false},
		{"100.89.0.9", "100.89.0.9/32", false},
		{"10.22.5.9", "10.22.5.0/24 ::/0", false},
		{"8.8.8.8", "8.8.8.8/32", false},
	} {
		p.BackendIP = sample.host
		p.BackendPrefixes = strings.Fields(sample.plan)
		p.BackendPlan = deployment.SHA([]byte(strings.Join(p.BackendPrefixes, "\n") + "\n"))
		if (p.Validate() == nil) != sample.ok {
			t.Fatalf("%s / %s", sample.host, sample.plan)
		}
		p.BackendPlan = deployment.SHA([]byte(sample.plan))
		if p.Validate() == nil {
			t.Fatal("missing plan approval")
		}
	}
}
