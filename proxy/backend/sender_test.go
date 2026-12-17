// sender_test.go|proxy/backend/sender_test.go|rev 4.2.0
package backend

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
	"github.com/google/uuid"
)

func TestConfirmationFraming(t *testing.T) {
	body := `{"disposition":"applied","signature":"YQ=="}`
	header := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n", len(body))
	for _, tail := range []string{"\x00", "\r\n", header + "\r\n" + body} {
		if _, err := readConfirmation(strings.NewReader(header + "\r\n" + body + tail)); err == nil {
			t.Error("accepted trailing data")
		}
	}
	for _, extra := range []string{"", "Set-Cookie: bad\r\n", "Transfer-Encoding: chunked\r\n", "Location: https://example.org/\r\n", "Content-Encoding: gzip\r\n", "Cache-Control: no-store\r\n", fmt.Sprintf("Content-Length: %d\r\n", len(body))} {
		c, err := readConfirmation(strings.NewReader(header + extra + "\r\n" + body))
		if (extra == "") != (err == nil) || err == nil && c.Disposition != "applied" {
			t.Errorf("incorrect framing decision for %q", extra)
		}
	}
}

// Reuse the two already commissioned test writers. No new claim may escape
// after the recipient has committed and lost the first reply.
func exerciseSender(t *testing.T, out Outbox, recipient Recipient, entry, identity tls.Certificate, roots *x509.CertPool) {
	t.Helper()
	ctx := context.Background()
	var writes, reads, applied atomic.Int32
	var canRead, canSend atomic.Bool
	srv := httptest.NewUnstartedServer(nil)
	addr := netip.MustParseAddrPort(srv.Listener.Addr().String())
	h := Receiver{Recipient: recipient, Host: fmt.Sprintf("example.com:%d", addr.Port()),
		Current: func(_ context.Context, _ Reference, lookup bool) bool { return !lookup || canRead.Load() },
		Execute: func(ctx context.Context, tx *sql.Tx, d Delivery) (bool, error) {
			applied.Add(1)
			_, err := tx.ExecContext(ctx, "INSERT INTO effects VALUES($1)", d.Command)
			return true, err
		}}
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == DispatchPath {
			writes.Add(1)
			// The caller loses every byte of the committed reply.
			h.ServeHTTP(discardReply{w}, r)
			panic(http.ErrAbortHandler)
		}
		reads.Add(1)
		h.ServeHTTP(w, r)
	})
	// The default httptest certificate is a CA. Use a distinct endpoint
	// signed by an independent, purpose-limited test root for real TLS.
	issuerPublic, issuerKey := testKey(t)
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "recipient-only"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(nil, root, root, issuerPublic, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(root)
	pub, key := testKey(t)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"example.com"}, NotBefore: root.NotBefore, NotAfter: root.NotAfter, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err = x509.CreateCertificate(nil, leaf, root, pub, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true}
	srv.StartTLS()
	defer srv.Close()
	id := uuid.NewString()
	j := out.Journal
	op := resourcegate.BackendOperation(j.Deployment, j.Resource, id)
	intent := deployment.SHA([]byte(id))
	s := Sender{Outbox: out, Identity: identity, Name: "example.com", Address: addr, Roots: trusted, Leaf: deployment.SHA(srv.Certificate().Raw),
		Current: func(_ context.Context, ref Reference, lookup bool) bool {
			return ref.Operation == op && (lookup && canRead.Load() || !lookup && canSend.Load())
		}}
	req := httptest.NewRequest(http.MethodPost, "/notice", nil)
	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: []*x509.Certificate{entry.Leaf}, VerifiedChains: [][]*x509.Certificate{{entry.Leaf}}}
	req.Header.Set("X-NetBranch-Operation-ID", id)
	req.Header.Set("X-NetBranch-Backend-Operation", op)
	req.Header.Set("X-NetBranch-Intent", intent)
	req.Header.Set("X-NetBranch-Expires-Ms", strconv.FormatInt(time.Now().Add(4900*time.Millisecond).UnixMilli(), 10))
	if _, err := out.Enqueue(req, []byte("one"), func(context.Context, *sql.Tx, []byte) (int, error) { return 202, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Dispatch(ctx, op, intent); err == nil || writes.Load() != 0 {
		t.Fatal("unapproved dispatch")
	}
	canSend.Store(true)
	if _, err := s.Dispatch(ctx, op, intent); err == nil || writes.Load() != 1 || applied.Load() != 1 {
		t.Fatal("lost reply case did not reach business effect", writes.Load(), applied.Load())
	}
	if _, err := s.Dispatch(ctx, op, intent); err == nil || writes.Load() != 1 {
		t.Fatal("duplicate dispatch")
	}
	canSend.Store(false)
	if _, err := s.Reconcile(ctx, op, intent); err == nil || reads.Load() != 0 {
		t.Fatal("unapproved lookup")
	}
	canRead.Store(true)
	for _, mode := range []tls.ClientAuthType{tls.NoClientCert, tls.RequestClientCert} {
		// The correct server key and name do not compensate for a
		// missing client identity or an incompatible list of issuers.
		var received atomic.Int32
		oneWay := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			received.Add(1)
		}))
		oneWay.TLS = srv.TLS.Clone()
		oneWay.TLS.ClientAuth = mode
		oneWay.TLS.ClientCAs = trusted
		oneWay.StartTLS()
		client := s
		client.Address = netip.MustParseAddrPort(oneWay.Listener.Addr().String())
		_, err := client.Reconcile(ctx, op, intent)
		oneWay.Close()
		if err == nil || received.Load() != 0 {
			t.Fatalf("sent lookup without mutually compatible TLS, mode %v", mode)
		}
	}
	bad := s
	bad.Leaf = deployment.SHA([]byte("other"))
	if _, err := bad.Reconcile(ctx, op, intent); err == nil || reads.Load() != 0 {
		t.Fatal("foreign leaf")
	}
	if _, err := s.Reconcile(ctx, op, deployment.SHA(nil)); err == nil || reads.Load() != 0 {
		t.Fatal("wrong intent")
	}
	c, err := s.Reconcile(ctx, op, intent)
	if err != nil || c.Disposition != "applied" || reads.Load() != 1 || writes.Load() != 1 || applied.Load() != 1 {
		t.Fatal("unable to recover historical confirmation", err, reads.Load())
	}
	record, err := out.History(ctx, op, intent)
	if err != nil || record.Confirmation == nil || record.Confirmation.Disposition != "applied" {
		t.Fatal("confirmation not retained")
	}
}

type discardReply struct{ http.ResponseWriter }

func (d discardReply) Unwrap() http.ResponseWriter { return d.ResponseWriter }
func (discardReply) Write([]byte) (int, error)     { return 0, context.Canceled }
