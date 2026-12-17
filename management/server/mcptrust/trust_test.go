// trust_test.go|management/server/mcptrust/trust_test.go|rev 4.2.0
//go:build linux

package mcptrust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sid = "33333333-3333-4333-8333-333333333333"

func signTest(key ed25519.PrivateKey, kind string, v any) []byte {
	b, _ := json.Marshal(v)
	if p, ok := v.([]byte); ok {
		b = p
	}
	enc := base64.RawURLEncoding.EncodeToString
	return []byte(enc(b) + "." + enc(ed25519.Sign(key, append([]byte("netbranch/mcp/"+kind+"\x00"), b...))))
}

type fixture struct {
	root ed25519.PrivateKey
	*Verifier
	dir    string
	r      *http.Request
	key    ed25519.PrivateKey
	grant  assertion
	snap   snapshot
	signed []byte
}

func put(t *testing.T, path string, b []byte) {
	t.Helper()
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func fixtureFor(t *testing.T) *fixture {
	t.Helper()
	// A protected parent is mandatory, use a private guest test directory.
	dir, e := os.MkdirTemp(".", "mcptest-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dir, _ = filepath.Abs(dir)
	if e = os.Mkdir(dir+"/ledger", 0700); e != nil {
		t.Fatal(e)
	}
	f := &fixture{dir: dir}
	now := time.Now().Unix()
	root, rk, _ := ed25519.GenerateKey(nil)
	f.root = rk
	online, key, _ := ed25519.GenerateKey(nil)
	f.key = key
	leaf := &x509.Certificate{Raw: []byte("synthetic"), NotBefore: time.Unix(now-60, 0), NotAfter: time.Unix(now+120, 0)}
	p := profile{V: 1, Aud: audience, Client: "agent", Deployment: sid, Epoch: 1, Origin: "https://manager.example:8443", Path: "/api/mcp", Policy: 1, Key: hex.EncodeToString(online), Previous: strings.Repeat("0", 64), Catalog: sum([]byte("list")), Leaf: sum(leaf.Raw), Tenant: "tenant", Issuer: "https://issuer.example", Stream: "44444444-4444-4444-8444-444444444444", Mode: 1, Tools: []string{"list_peers"}, Iat: now - 20, Exp: now + 600}
	profileWire := signTest(rk, "profile", p)
	c := config{Version: 1, Client: p.Client, Subject: sid, UserID: "local", AccountID: "account", Origin: p.Origin, RootKey: hex.EncodeToString(root), Tenant: p.Tenant, Deployment: p.Deployment, Issuer: p.Issuer, Epoch: 1, ProfileSHA256: sum(profileWire), Mode: 1, Tools: p.Tools, ProfileFile: dir + "/profile", StateFile: dir + "/state", LedgerDir: dir + "/ledger"}
	trusted, _ := json.Marshal(c)
	put(t, dir+"/config", trusted)
	put(t, c.ProfileFile, profileWire)
	put(t, c.LedgerDir+"/floor", []byte(c.ProfileSHA256))
	f.Verifier, e = Open(dir+"/config", p.Catalog)
	if e != nil {
		t.Fatal(e)
	}
	f.now = func() time.Time { return time.Unix(now, 0) }
	f.grant = assertion{V: 1, Aud: p.Aud, Iss: p.Issuer, Client: p.Client, Profile: c.ProfileSHA256, Tenant: p.Tenant, Leaf: p.Leaf, Mode: 1, Sub: sid, Grant: sid, JTI: sid, Session: sid, Tools: p.Tools, Epoch: 1, Iat: now - 5, Exp: now + 90}
	f.signed = signTest(key, "assertion", f.grant)
	f.snap = snapshot{V: 1, Epoch: 1, Profile: c.ProfileSHA256, Stream: p.Stream, Seq: 1, Active: []string{sum(f.signed)}, Revoked: []string{}, Iat: now - 1, Exp: now + 12}
	put(t, c.StateFile, signTest(key, "state", f.snap))
	f.r = httptest.NewRequest("POST", p.Origin+p.Path, nil)
	f.r.Header.Set("Authorization", "MCP "+string(f.signed))
	f.r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}, Version: tls.VersionTLS13}
	return f
}
func TestPeerChainCapsDisclosure(t *testing.T) {
	for _, intermediate := range []bool{false, true} {
		f := fixtureFor(t)
		at := f.now()
		leaf := f.r.TLS.PeerCertificates[0]
		short := leaf
		if intermediate {
			short = &x509.Certificate{Raw: []byte("issuer"), IsCA: true, NotBefore: at.Add(-time.Minute)}
			f.r.TLS.VerifiedChains[0] = append(f.r.TLS.VerifiedChains[0], short)
		}
		short.NotAfter = at.Add(2 * time.Second)
		p, err := f.Authenticate(f.r)
		if err != nil || !p.StateDeadline().Equal(short.NotAfter) {
			t.Fatal("identity lifetime lost", err)
		}
		f.now = func() time.Time { return short.NotAfter }
		if p.Recheck(t.Context(), "list_peers") == nil {
			t.Fatal("disclosed after identity expiry")
		}
		if _, err = f.Authenticate(f.r); err == nil {
			t.Fatal("admitted a previously verified expired TLS identity")
		}
	}
}

func TestWithdrawalAndPersistence(t *testing.T) {
	f := fixtureFor(t)
	proof, err := f.Authenticate(f.r)
	if err != nil || proof.UserID != "local" {
		t.Fatal(err)
	}
	if proof.Recheck(context.Background(), "list_groups") == nil {
		t.Fatal("wrong tool")
	}
	old := f.snap
	f.snap.Seq++
	f.snap.Revoked = f.snap.Active
	f.snap.Active = []string{}
	wire := signTest(f.key, "state", f.snap)
	if seq, e := f.accept(wire); e != nil || seq != 2 {
		t.Fatal(e)
	}
	if _, e := f.accept(wire); e != nil {
		t.Fatal(e)
	}
	if proof.Recheck(context.Background(), "list_peers") == nil {
		t.Fatal("withdrawn during call")
	}
	v, e := Open(f.dir+"/config", f.p.Catalog)
	if e != nil {
		t.Fatal(e)
	}
	for _, seq := range []int64{1, 2, 3} {
		old.Seq = seq
		if _, e = v.accept(signTest(f.key, "state", old)); e == nil {
			t.Fatal("restored terminal assertion")
		}
	}
	if e = os.Remove(f.c.LedgerDir + "/floor"); e != nil {
		t.Fatal(e)
	}
	if _, err := v.Status(); err == nil {
		t.Fatal("reseeded missing floor")
	}
}
func TestBoundRequest(t *testing.T) {
	f := fixtureFor(t)
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Host = "wrong" }, func(r *http.Request) { r.Method = "GET" }, func(r *http.Request) { r.URL.RawQuery = "x=1" },
		func(r *http.Request) { r.TLS = nil }, func(r *http.Request) { r.Header.Add("Authorization", "MCP duplicate") },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+string(f.signed)) },
		func(r *http.Request) { r.Header.Set("Authorization", "MCP "+string(f.signed)+"=") },
	} {
		r := f.r.Clone(context.Background())
		mutate(r)
		if _, e := f.Authenticate(r); e == nil {
			t.Fatal("bad request accepted")
		}
	}
	if err := f.Suspend(); err != nil {
		t.Fatal(err)
	}
	if _, e := f.Authenticate(f.r); e == nil {
		t.Fatal("suspended")
	}
}
func TestExpiryAndSignedShape(t *testing.T) {
	f := fixtureFor(t)
	raw, _ := json.Marshal(f.grant)
	for _, b := range [][]byte{append([]byte(" "), raw...), bytes.Replace(raw, []byte("{"), []byte("{\"v\":1,"), 1), bytes.Replace(raw, []byte("{"), []byte("{\"extra\":1,"), 1)} {
		var a assertion
		if check(signTest(f.key, "assertion", b), "assertion", f.p.Key, &a) {
			t.Fatal("accepted alternate JSON")
		}
	}
	if _, e := f.Authenticate(f.r); e != nil {
		t.Fatal(e)
	}
	f.now = func() time.Time { return time.Unix(f.snap.Exp, 0) }
	if _, e := f.Authenticate(f.r); e == nil {
		t.Fatal("expired snapshot")
	}
}
func TestStoredTrust(t *testing.T) {
	f := fixtureFor(t)
	path := f.dir + "/config"
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	for _, b := range [][]byte{bytes.Replace(raw, []byte("issuer"), []byte("Issuer"), 1), bytes.Replace(raw, []byte("{"), []byte("{\"version\":1,"), 1)} {
		put(t, path, b)
		if _, e := Open(path, f.p.Catalog); e == nil {
			t.Fatal("ambiguous config")
		}
	}
	put(t, path, raw)
	if e = os.Link(path, path+"2"); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(path, f.p.Catalog); e == nil {
		t.Fatal("linked profile")
	}
}

func TestReceiverOrdering(t *testing.T) {
	f := fixtureFor(t)
	frame := func() []byte { return signTest(f.key, "state", f.snap) }
	if n, e := f.accept(frame()); n != 1 || e != nil {
		t.Fatal("delivery")
	}
	if n, e := f.accept(frame()); n != 1 || e != nil {
		t.Fatal("lost acknowledgement")
	}
	old := frame()
	f.snap.Active = []string{}
	if _, e := f.accept(frame()); e == nil {
		t.Fatal("conflicting sequence")
	}
	f.snap.Seq++
	f.snap.Revoked = []string{sum(f.signed)}
	if _, e := f.accept(frame()); e != nil {
		t.Fatal("revoke")
	}
	if _, e := f.accept(old); e == nil {
		t.Fatal("restored state")
	}
	f.snap.Seq++
	f.snap.Revoked = []string{}
	if _, e := f.accept(frame()); e == nil {
		t.Fatal("forgot terminal decision")
	}
	if e := f.Suspend(); e != nil {
		t.Fatal(e)
	}
	f.snap.Revoked = []string{sum(f.signed)}
	if _, e := f.accept(frame()); e == nil {
		t.Fatal("suspended reader")
	}
}
func TestCredentialRestrictions(t *testing.T) {
	if tools(1, []string{"get_cluster_health"}) || tools(2, []string{"get_password"}) || !tools(2, []string{"get_cluster_health", "list_groups"}) {
		t.Fatal("scope")
	}
	f := fixtureFor(t)
	f.r.TLS.PeerCertificates[0].Raw = []byte("different")
	if _, e := f.Authenticate(f.r); e == nil {
		t.Fatal("wrong leaf")
	}
	f = fixtureFor(t)
	f.r.Header.Add("Authorization", string(f.signed))
	if _, e := f.Authenticate(f.r); e == nil {
		t.Fatal("repeated credential")
	}
	f = fixtureFor(t)
	f.snap.Exp = f.snap.Iat + 16
	if _, e := f.accept(signTest(f.key, "state", f.snap)); e == nil {
		t.Fatal("oversized validity interval")
	}
}
func TestIndependentFeedOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires disposable guest root")
	}
	f := fixtureFor(t)
	dir := f.dir + "/handoff"
	if os.Mkdir(dir, 0750) != nil || os.Chown(dir, 65534, 65534) != nil || os.Chmod(dir, os.ModeSetgid|0750) != nil {
		t.Fatal("handoff setup")
	}
	f.c.StateWriterUID = 65534
	f.c.StateFile = dir + "/state"
	put(t, f.c.StateFile, signTest(f.key, "state", f.snap))
	if _, e := f.current(); e == nil {
		t.Fatal("wrong owner")
	}
	if os.Chown(f.c.StateFile, 65534, 65534) != nil || os.Chmod(f.c.StateFile, 0640) != nil {
		t.Fatal("delivery identity")
	}
	if _, e := f.current(); e != nil {
		t.Fatal("signed delivery")
	}
	if os.Chmod(f.c.StateFile, 0660) != nil {
		t.Fatal("mode")
	}
	if _, e := f.current(); e == nil {
		t.Fatal("group-writable state")
	}
}

func TestRequestLifetimeIsMonotonic(t *testing.T) {
	f := fixtureFor(t)
	p, e := f.Authenticate(f.r)
	if e != nil || p.StateDeadline().Unix() != f.snap.Exp {
		t.Fatal("did not bind state")
	}
	original := f.snap.Exp
	for _, delta := range []int64{1, -1, 1} {
		f.snap.Seq++
		f.snap.Exp = original + delta
		if _, e := f.accept(signTest(f.key, "state", f.snap)); e != nil {
			t.Fatal(e)
		}
		if p.Recheck(t.Context(), "list_peers") != nil {
			t.Fatal("lost permission")
		}
		want := original
		if f.snap.Seq >= 3 {
			want--
		}
		if p.StateDeadline().Unix() != want {
			t.Fatal("deadline extension")
		}
	}
}
