// journal_transport_test.go|proxy/backend/journal_transport_test.go|rev 4.2.0
package backend

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/google/uuid"
)

func TestJournalTransportLifetime(t *testing.T) {
	identity, _ := clientIdentity(t)
	leaf := identity.Leaf
	other, _ := clientIdentity(t)
	pin := deployment.SHA(leaf.Raw)
	signer, _ := testKey(t)
	now := time.Now()
	// A previously established channel can survive past either certificate.
	issuer := &x509.Certificate{NotBefore: leaf.NotBefore, NotAfter: now.Add(time.Second)}
	state := tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true,
		PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, issuer}}}
	if until := verifiedUntil(&state, pin, now, signer); !until.Equal(issuer.NotAfter) {
		t.Fatalf("transport must stop at earlier issuer expiry, got %v", until)
	}
	for name, sample := range map[string]time.Time{"expired-issuer": issuer.NotAfter, "expired-leaf": leaf.NotAfter, "future-leaf": leaf.NotBefore.Add(-time.Second)} {
		t.Run(name, func(t *testing.T) {
			if !verifiedUntil(&state, pin, sample, signer).IsZero() {
				t.Fatal("invalid time accepted")
			}
		})
	}
	state.VerifiedChains = [][]*x509.Certificate{{leaf}}
	if !verifiedUntil(&state, pin, now, signer).Equal(leaf.NotAfter) {
		t.Fatal("exact leaf expiry was lost")
	}
	if !verifiedUntil(&state, pin, now, signer, leaf.PublicKey.(ed25519.PublicKey)).IsZero() {
		t.Fatal("TLS key reused as receipt signer")
	}
	for name, change := range map[string]func(*tls.ConnectionState){
		"resumed":       func(s *tls.ConnectionState) { s.DidResume = true },
		"pending":       func(s *tls.ConnectionState) { s.HandshakeComplete = false },
		"wrong-version": func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		"no-chain":      func(s *tls.ConnectionState) { s.VerifiedChains = nil },
		"empty-chain":   func(s *tls.ConnectionState) { s.VerifiedChains = [][]*x509.Certificate{{}} },
		"foreign-leaf":  func(s *tls.ConnectionState) { s.VerifiedChains = [][]*x509.Certificate{{other.Leaf}} },
		"no-leaf":       func(s *tls.ConnectionState) { s.PeerCertificates = nil },
		"nil-issuer":    func(s *tls.ConnectionState) { s.VerifiedChains = [][]*x509.Certificate{{leaf, nil}} },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := state
			change(&candidate)
			if !verifiedUntil(&candidate, pin, now, signer).IsZero() {
				t.Fatal("unverified channel accepted")
			}
		})
	}
}

func TestJournalCurrentMutualTLS(t *testing.T) {
	identity, pool := clientIdentity(t)
	_, key := testKey(t)
	// This handler checks only transport binding. The separate application
	// outcome suite exercises the real PostgreSQL transaction and status path.
	j := Journal{DB: new(sql.DB), Deployment: uuid.NewString(), Resource: uuid.NewString(),
		GatewaySHA256: deployment.SHA(identity.Leaf.Raw), Key: key}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !j.gatewayUntil(r).Equal(identity.Leaf.NotAfter) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		other := j
		other.Key = identity.PrivateKey.(ed25519.PrivateKey)
		if !other.gatewayUntil(r).IsZero() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		other = j
		other.GatewaySHA256 = deployment.SHA([]byte("unrelated leaf"))
		if !other.gatewayUntil(r).IsZero() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, SessionTicketsDisabled: true}
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{identity}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("transport verification returned %d", res.StatusCode)
	}
}
