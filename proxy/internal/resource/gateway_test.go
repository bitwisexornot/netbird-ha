// gateway_test.go|proxy/internal/resource/gateway_test.go|rev 4.0.0
package resource

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
	pb "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func apiRequest() *http.Request {
	r := httptest.NewRequest("POST", "/approved", strings.NewReader("{}"))
	r.Host = "service.example.test"
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: r.Host}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Request-ID", uuid.NewString())
	return r
}
func TestResourceInput(t *testing.T) {
	p := resourcegate.Policy{Origin: "https://service.example.test", Mode: "resource", Routes: []resourcegate.Route{{Method: "POST", Path: "/approved"}}}
	r := apiRequest()
	body, id, ok := readRequest(r, p)
	if !ok || string(body) != "{}" || id != r.Header.Get("X-Request-ID") {
		t.Fatal("valid metadata refused")
	}
	for n, bad := range []func(*http.Request){
		func(r *http.Request) { r.URL.RawQuery = "a=b" }, func(r *http.Request) { r.URL.ForceQuery = true },
		func(r *http.Request) { r.Header.Set("X-Netbranch-User-Id", "text") }, func(r *http.Request) { r.Header.Set("X-Forwarded-For", "text") },
		func(r *http.Request) { r.Header.Set("Cookie", "identity=bad") }, func(r *http.Request) { r.Header.Set("X-NetBranch-Operation-ID", uuid.NewString()) }, func(r *http.Request) { r.Header.Set("Forwarded", "for=1.2.3.4") },
		func(r *http.Request) { r.Header.Set("X-Original-URL", "/other") }, func(r *http.Request) { r.Header.Set("Upgrade", "websocket") },
		func(r *http.Request) { r.Host = "other.test" }, func(r *http.Request) { r.TLS.ServerName = "other.test" },
		func(r *http.Request) { r.TLS = nil }, func(r *http.Request) { r.TLS.Version = tls.VersionTLS12 },
		func(r *http.Request) { r.Header.Add("X-Request-ID", uuid.NewString()) }, func(r *http.Request) { r.Header.Del("X-Request-ID") },
		func(r *http.Request) { r.URL.RawPath = "/%61pproved" }, func(r *http.Request) { r.RequestURI = "/other" },
		func(r *http.Request) { r.ContentLength = -1 }, func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		func(r *http.Request) { r.ContentLength = 3 }, func(r *http.Request) { r.ContentLength = 32769 },
		func(r *http.Request) { r.Trailer = http.Header{"Late": []string{"x"}} }, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
	} {
		r = apiRequest()
		bad(r)
		if _, _, ok = readRequest(r, p); ok {
			t.Fatalf("request %d accepted", n)
		}
	}
}

// Management is a separate trust domain. This fixture signs a private route
// using the public wire protocol and nothing from the local gateway state.
type rpcFixture struct {
	policy      resourcegate.Policy
	key         ed25519.PrivateKey
	phase       int
	deny        bool
	proof       *pb.ResourceProof
	observedTTL time.Duration
}

func (f *rpcFixture) AuthorizeResource(_ context.Context, i *pb.ResourceIntent, _ ...grpc.CallOption) (*pb.ResourceProof, error) {
	f.phase++
	if f.deny {
		return nil, resourcegate.ErrDenied
	}
	if f.phase == 1 && i.Phase == pb.ResourceIntent_RESERVE {
		now := time.Now().UnixMilli()
		g := &pb.ResourceProof{OperationId: i.OperationId, IssuedMs: now, ExpiresMs: now + 4900}
		raw, e := proto.MarshalOptions{Deterministic: true}.Marshal(i)
		if e != nil {
			return nil, e
		}
		g.Signature = ed25519.Sign(f.key, []byte(fmt.Sprintf("netbranch/private-target/2\n%s\n%s\n%d\n%d\n", f.policy.Deployment, deployment.SHA(raw), now, g.ExpiresMs)))
		g.ProofSha256 = deployment.SHA(g.Signature)
		f.proof = g
		return g, nil
	}
	if i.ProofSha256 != f.proof.ProofSha256 {
		return nil, resourcegate.ErrDenied
	}
	if f.phase == 3 && f.observedTTL != 0 {
		f.proof.ExpiresMs = time.Now().Add(f.observedTTL).UnixMilli()
	}
	if f.phase == 2 && i.Phase == pb.ResourceIntent_DISPATCH || f.phase == 3 && i.Phase == pb.ResourceIntent_OBSERVED && i.ObservedStatus == 200 {
		return f.proof, nil
	}
	return nil, resourcegate.ErrDenied
}

type boundedRecorder struct {
	*httptest.ResponseRecorder
	until time.Time
	fault string
}

func (r *boundedRecorder) Write(b []byte) (int, error) {
	if r.fault == "short" {
		return len(b) - 1, nil
	}
	return r.ResponseRecorder.Write(b)
}

func (r *boundedRecorder) FlushError() error {
	switch r.fault {
	case "flush":
		return io.ErrUnexpectedEOF
	case "slow":
		if r.until.IsZero() {
			return io.ErrClosedPipe
		}
		time.Sleep(time.Until(r.until) + time.Millisecond)
	}
	r.ResponseRecorder.Flush()
	return nil
}

func (r *boundedRecorder) SetWriteDeadline(t time.Time) error {
	r.until = t
	return nil
}

func TestDeadlineResetFailure(t *testing.T) {
	defer func() {
		if recover() != http.ErrAbortHandler {
			t.Fatal("deadline failure did not abort connection")
		}
	}()
	resetDeadline(func(tm time.Time) error {
		if !tm.IsZero() {
			t.Fatal("unexpected deadline")
		}
		return http.ErrNotSupported
	})
}

func TestPrivateResourceTLS(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	id := base64.StdEncoding.EncodeToString(pub)
	client := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	clientDER, err := x509.CreateCertificate(rand.Reader, client, client, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	pair := tls.Certificate{Certificate: [][]byte{clientDER}, PrivateKey: key, Leaf: parsed}
	trusted := x509.NewCertPool()
	trusted.AddCert(parsed)
	var calls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.Version != tls.VersionTLS13 || r.Header.Get("X-Application-Authorization") != "independent" || r.Header.Get("X-Request-ID") != "" || !deployment.ID(r.Header.Get("X-NetBranch-Operation-ID")) || r.Header.Get("Authorization") != "" || r.Header.Get("X-Custom") != "" || r.Host != "example.com" || r.RequestURI != "/approved" {
			t.Error("credential isolation or endpoint")
		}
		w.Header().Set("Set-Cookie", "ignored")
		w.Header().Set("Location", "https://other.test")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trusted}
	var handshakes atomic.Int32
	var serverOnly atomic.Bool
	server.TLS.GetConfigForClient = func(_ *tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		if serverOnly.Load() {
			cfg := server.TLS.Clone()
			cfg.ClientAuth = tls.NoClientCert
			cfg.ClientCAs = nil
			return cfg, nil
		}
		return server.TLS, nil
	}
	server.StartTLS()
	defer server.Close()
	cert := server.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	address := server.Listener.Addr().(*net.TCPAddr)
	p := resourcegate.Policy{Origin: "https://service.example.test", Mode: "private", Routes: []resourcegate.Route{{Method: "GET", Path: "/approved"}}, BackendIP: address.IP.String(), BackendPort: uint16(address.Port), SAN: "example.com", Leaf: deployment.SHA(cert.Raw), Account: "acct", Service: "svc", Deployment: uuid.NewString(), Resource: uuid.NewString(), Revision: 1, Until: time.Now().Add(time.Minute).UnixMilli(), Proxy: "node", Cluster: "proxy.example.test", ClientLeaf: deployment.SHA(clientDER), ManagementKey: hex.EncodeToString(pub)}
	// Only the fixture dials loopback. A production enrollment rejects loopback.
	target := &gatewayTarget{policy: p, tls: &tls.Config{RootCAs: roots, ServerName: p.SAN, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}}
	rpc := &rpcFixture{policy: p, key: key}
	g := Gateway{rpc: rpc, targets: map[string]*gatewayTarget{"svc": target}}
	fault := ""
	send := func(current func() bool) (bool, int) {
		r := apiRequest()
		r.Body = http.NoBody
		r.Method = "GET"
		r.ContentLength = 0
		r.Header.Set("X-Application-Authorization", "independent")
		r.Header.Set("X-Custom", "do-not-send")
		w := &boundedRecorder{ResponseRecorder: httptest.NewRecorder(), fault: fault}
		ok, status := g.Serve(w, r, "acct", "svc", netip.MustParseAddr("100.89.1.2"), id, current)
		if ok && (!w.Flushed || !w.until.IsZero() || w.Code != 200 || w.Body.String() != "{}" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "") {
			t.Fatal("unsafe response")
		}
		return ok, status
	}
	live := func() bool { return true }
	rpc.deny = true
	if ok, _ := send(live); ok || rpc.phase != 1 || handshakes.Load() != 0 || calls.Load() != 0 {
		t.Fatal("backend handshake before reservation")
	}
	rpc.phase, rpc.deny = 0, false
	if ok, status := send(live); !ok || calls.Load() != 1 || rpc.phase != 3 || handshakes.Load() != 1 {
		t.Fatalf("forwarding failed: %d, %d, %d", status, calls.Load(), rpc.phase)
	}
	// Same pinned server, but this connection did not select the client
	// identity. A preceding mutual handshake must not qualify this one.
	serverOnly.Store(true)
	rpc.phase = 0
	if ok, status := send(live); ok || status != 503 || rpc.phase != 1 || handshakes.Load() != 2 || calls.Load() != 1 {
		t.Fatal("server-only TLS advanced beyond reservation")
	}
	serverOnly.Store(false)
	target.clientIssuers = []*x509.Certificate{{NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(3 * time.Second)}}
	rpc.phase = 0
	if ok, status := send(live); ok || status != 503 || rpc.phase != 1 || calls.Load() != 1 {
		t.Fatal("short issuer lifetime advanced beyond reservation")
	}
	target.clientIssuers = nil
	rpc.phase = 0
	checks := 0
	if ok, _ := send(func() bool { checks++; return checks < 3 }); ok || calls.Load() != 1 {
		t.Fatal("roster withdrawal ignored")
	}
	rpc.phase = 0
	target.policy.Leaf = deployment.SHA([]byte("wrong"))
	if ok, _ := send(live); ok || calls.Load() != 1 || rpc.phase != 1 {
		t.Fatal("wrong pin reached dispatch")
	}
	target.policy = p
	rpc.phase = 0
	rpc.observedTTL = -time.Second
	if ok, _ := send(live); ok || calls.Load() != 2 || rpc.phase != 3 {
		t.Fatal("expired observation released content")
	}
	for _, mode := range []string{"short", "flush", "slow"} {
		t.Run(mode, func(t *testing.T) {
			rpc.phase = 0
			fault = mode
			rpc.observedTTL = 350 * time.Millisecond
			defer func() {
				if recover() != http.ErrAbortHandler || rpc.phase != 3 {
					t.Fatal("uncertain output did not abort")
				}
			}()
			send(live)
		})
	}
}

func TestVerifiedPathWindow(t *testing.T) {
	now := time.Unix(1800000000, 0)
	end := now.Add(5 * time.Second)
	valid := &x509.Certificate{NotBefore: now, NotAfter: end.Add(time.Second)}
	if !chainCovers([]*x509.Certificate{valid, valid}, now, end) {
		t.Fatal("valid path refused")
	}
	for _, path := range [][]*x509.Certificate{
		nil, {valid, nil}, {valid, {NotBefore: now, NotAfter: end}},
		{valid, {NotBefore: end, NotAfter: end.Add(time.Hour)}},
	} {
		if chainCovers(path, now, end) {
			t.Fatal("path does not cover the full interval")
		}
	}
}

func TestExplicitReadID(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		p := resourcegate.Policy{Origin: "https://service.example.test", Mode: "private", Routes: []resourcegate.Route{{Method: method, Path: "/approved"}}}
		r := apiRequest()
		r.Method, r.Body, r.ContentLength = method, http.NoBody, 0
		r.Header.Del("X-Request-ID")
		if _, _, ok := readRequest(r, p); ok {
			t.Fatalf("accepted %s without operation UUID", method)
		}
		id := uuid.NewString()
		r.Header.Set("X-Request-ID", id)
		if _, got, ok := readRequest(r, p); !ok || got != id {
			t.Fatalf("lost client UUID for %s", method)
		}
	}
}

func TestResponseBoundaries(t *testing.T) {
	const maxBody = 1 << 20
	const header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
	const chunk = "Transfer-Encoding: chunked\r\n"
	const body = "\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n"
	data := strings.Repeat("x", maxBody)
	p := resourcegate.Policy{Mode: "resource"}
	for _, tc := range []struct {
		name, wire string
		size       int
	}{
		{"split", header + chunk + body, 2},
		{"limit", header + chunk + "\r\n100000\r\n" + data + "\r\n0\r\n\r\n", maxBody},
		{"oversize", header + chunk + "\r\n100001\r\n" + data + "x\r\n0\r\n\r\n", -1},
		{"length", header + "Content-Length: 2\r\n\r\n{}", 2},
		{"conflict", header + chunk + "Content-Length: 2\r\n" + body, -1},
		{"double", header + chunk + chunk + body, -1},
		{"encoding", header + chunk + "Content-Encoding: gzip\r\n" + body, -1},
		{"declared", header + chunk + "Trailer: X-Late\r\n" + body, -1},
		{"late", header + chunk + "\r\n2\r\n{}\r\n0\r\nX-Late: y\r\n\r\n", -1},
		{"truncated", header + chunk + "\r\n2\r\n{}", -1},
		{"redirect", "HTTP/1.1 307 Temporary Redirect\r\nContent-Length: 0\r\n\r\n", -1},
		{"close", header + "\r\n{}", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/approved", nil)
			_, payload, _, err := readResponse(strings.NewReader(tc.wire), r, p, &pb.ResourceIntent{})
			if (err == nil) != (tc.size >= 0) || err == nil && len(payload) != tc.size || err != nil && len(payload) != 0 {
				t.Fatalf("returned %d bytes and %v", len(payload), err)
			}
		})
	}
}

func TestStatusReceiptFraming(t *testing.T) {
	const base = "HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nX-NetBranch-Receipt: signed-receipt\r\n"
	request := httptest.NewRequest(http.MethodGet, "/.well-known/netbranch-outcome", nil)
	for _, tc := range []struct {
		name, wire string
		allow      bool
	}{
		{"bodyless", base + "\r\n", true},
		{"content length", base + "Content-Length: 0\r\n\r\n", false},
		{"positive length", base + "Content-Length: 4\r\n\r\ndata", false},
		{"chunked", base + "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", false},
		{"compression", base + "Content-Encoding: gzip\r\n\r\n", false},
		{"trailer", base + "Trailer: X-Other\r\n\r\n", false},
		{"duplicate receipt", base + "X-NetBranch-Receipt: signed-receipt\r\n\r\n", false},
		{"conflicting cache", base + "Cache-Control: public\r\n\r\n", false},
		{"redirect", base + "Location: https://elsewhere.example\r\n\r\n", false},
		{"oversize", base + "X-Long: " + strings.Repeat("a", 8192) + "\r\n\r\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readStatusReceipt(strings.NewReader(tc.wire), request)
			if tc.allow && (err != nil || got != "signed-receipt") || !tc.allow && (err == nil || got != "") {
				t.Fatalf("unexpected status receipt: %q, %v", got, err)
			}
		})
	}
}
