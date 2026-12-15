// policy_test.go|management/server/resourcegate/policy_test.go|rev 2.0.0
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
		Issuer: "issuer", Audience: "netbird-proxy-sales", Revision: 17, Until: now + 60000, BackendIP: "10.22.5.9", BackendPort: 8443, SAN: "app.example.test", Leaf: deployment.SHA([]byte("server")),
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
	d := Decision{Protocol: 1, ID: uuid.NewString(), Operation: i.OperationId, Allowed: true, Expires: g.ExpiresMs, Revision: g.Revision, PolicyRevision: p.Revision, Evidence: deployment.SHA([]byte("opaque"))}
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
var pg = flag.Bool("resource-local-pg", false, "use an isolated disposable PostgreSQL database named nbha_resource_test")

func TestDurableResource(t *testing.T) {
	if !*pg {
		t.Skip("requires disposable PostgreSQL guest")
	}
	db, e := sql.Open("pgx", "host=/var/run/postgresql dbname=nbha_resource_test sslmode=disable")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	// This fixture is an isolated schema in a disposable guest database.
	if _, e = db.Exec(schema); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`CREATE TABLE authority_leases(subject uuid, peer_id text,peer_key text);
 CREATE TABLE authority_live_peers(peer_id text,peer_key text,account_id text,policy_deadline timestamptz);`); e != nil {
		t.Fatal(e)
	}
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
	if _, e = call(); e == nil {
		t.Fatal("duplicate reserve")
	}
	i.Phase = pb.ResourceIntent_DISPATCH
	i.ProofSha256 = g.ProofSha256
	i.BodySha256 = deployment.SHA([]byte("[]"))
	if _, e = call(); e == nil {
		t.Fatal("changed dispatch")
	}
	i.BodySha256 = deployment.SHA([]byte("{}"))
	outcomes := make(chan bool, 2)
	for range 2 {
		go func() { _, e := call(); outcomes <- e == nil }()
	}
	if (<-outcomes) == (<-outcomes) {
		t.Fatal("exactly one replica must win")
	}
	if _, e = call(); e == nil {
		t.Fatal("duplicate dispatch")
	}
	i.Phase = pb.ResourceIntent_OBSERVED
	i.ObservedStatus = 201
	if _, e = call(); e != nil {
		t.Fatal(e)
	}
	if _, e = call(); e == nil {
		t.Fatal("duplicate observation")
	}
	if _, e = db.Exec(`DELETE FROM authority_live_peers WHERE peer_id='listener'`); e != nil {
		t.Fatal(e)
	}
	i.Phase = pb.ResourceIntent_RESERVE
	i.OperationId = uuid.NewString()
	i.ObservedStatus = 0
	i.ProofSha256 = ""
	if _, e = call(); e == nil {
		t.Fatal("withdrawn listener authorized")
	}
	var count int
	if e = db.QueryRow(`SELECT count(*) FROM resource_dispatch WHERE phase='observed' AND observed_status=201`).Scan(&count); e != nil || count != 1 {
		t.Fatalf("evidence: %v %d", e, count)
	}
}
