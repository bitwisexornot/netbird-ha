// outcome_test.go|proxy/internal/resource/outcome_test.go|rev 4.2.0
package resource

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"flag"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
	"github.com/bitwisexornot/netbranch/proxy/backend"
	pb "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
)

var useAppPG = flag.Bool("backend-local-pg", false, "use two isolated disposable application databases in a guest")

func TestApplicationOutcome(t *testing.T) {
	if !*useAppPG {
		t.Skip("requires a disposable application PostgreSQL database")
	}
	// Each controlled owner has its own database, TLS identity, deployment,
	// resource and receipt key. Reuse a prior owner's exact operation and
	// intent on the second endpoint to verify that it cannot recover that
	// owner's prior authorization or effect.
	var prior Lookup
	t.Run("first-owner", func(t *testing.T) {
		prior = applicationOutcome(t, "nbha_outcomes_v3_test", "owner-one.example", Lookup{})
	})
	if prior.Operation == "" {
		t.Fatal("first owner did not produce a receipt")
	}
	t.Run("second-owner", func(t *testing.T) {
		applicationOutcome(t, "nbha_outcomes_second_test", "owner-two.example", prior)
	})
}

func applicationOutcome(t *testing.T, database, hostname string, prior Lookup) Lookup {
	t.Helper()
	db, err := sql.Open("pgx", "host=/var/run/postgresql dbname="+database+" sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(backend.Schema + "CREATE TABLE effects(val text NOT NULL);"); err != nil {
		t.Fatal(err)
	}
	key, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, clientPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(4), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, clientPub, clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	clients := x509.NewCertPool()
	clients.AddCert(clientCert)
	j := backend.Journal{DB: db, Deployment: uuid.NewString(), Resource: uuid.NewString(), GatewaySHA256: deployment.SHA(der), Key: priv}
	secondPub, secondPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cert.SerialNumber = big.NewInt(5)
	secondDER, err := x509.CreateCertificate(rand.Reader, cert, cert, secondPub, secondPriv)
	if err != nil {
		t.Fatal(err)
	}
	secondCert, err := x509.ParseCertificate(secondDER)
	if err != nil {
		t.Fatal(err)
	}
	clients.AddCert(secondCert)
	j2 := j
	j2.GatewaySHA256 = deployment.SHA(secondDER)
	var calls atomic.Int64
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		journal := j
		if deployment.SHA(r.TLS.PeerCertificates[0].Raw) == j2.GatewaySHA256 {
			journal = j2
		}
		if r.URL.Path == backend.StatusPath {
			journal.ServeStatus(w, r)
			return
		}
		body, e := io.ReadAll(r.Body)
		if e != nil || r.Header.Get("X-Application-Authorization") != "private" || r.Header.Get("Authorization") != "" || string(body) != "{}" {
			w.WriteHeader(403)
			return
		}
		result, e := journal.Apply(r, func(ctx context.Context, tx *sql.Tx) (int, error) {
			calls.Add(1)
			_, e := tx.ExecContext(ctx, "INSERT INTO effects VALUES($1)", r.URL.Path)
			if r.URL.Path == "/abort" {
				return 0, io.ErrUnexpectedEOF
			}
			if r.URL.Path == "/deny" {
				return 403, e
			}
			return 201, e
		})
		if e != nil {
			w.WriteHeader(409)
			return
		}
		if r.URL.Path == "/lost" {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("X-NetBranch-Receipt", result.Receipt)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(result.Status)
		_, _ = io.WriteString(w, "{}")
	})
	// httptest's default leaf is shared between all instances. Give each
	// application its own TLS server key and DNS identity, independently of
	// the receipt key and either gateway client identity.
	serverPublic, serverPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{hostname},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, serverTemplate, serverPublic, serverPrivate)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients,
		Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER}, PrivateKey: serverPrivate}},
	}
	s.StartTLS()
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	addr := s.Listener.Addr().(*net.TCPAddr)
	p := resourcegate.Policy{Deployment: j.Deployment, Resource: j.Resource, SAN: hostname, BackendIP: addr.IP.String(), BackendPort: uint16(addr.Port), Leaf: deployment.SHA(s.Certificate().Raw), ReceiptKey: hex.EncodeToString(key)}
	target := gatewayTarget{policy: p, tls: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, ServerName: p.SAN, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: clientPriv, Leaf: clientCert}}}}
	ctx := context.Background()
	if prior.Operation != "" {
		if got, err := target.reconcile(ctx, prior); err == nil || got.Application != nil {
			t.Fatal("foreign owner outcome disclosed")
		}
	}
	var lost Lookup
	for _, path := range []string{"/lost", "/deny", "/update", "/abort"} {
		in := httptest.NewRequest("POST", path, nil)
		in.Header.Set("X-Application-Authorization", "private")
		in.Header.Set("Authorization", "unrelated")
		i := &pb.ResourceIntent{OperationId: uuid.NewString(), Method: "POST", Path: path, BodySha256: deployment.SHA([]byte("{}")), BodyBytes: 2}
		attempt := func() (int, error) {
			conn, e := target.dial(ctx)
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			deadline := time.Now().Add(4 * time.Second)
			if e = conn.SetDeadline(deadline); e != nil {
				t.Fatal(e)
			}
			n, _, _, e := forward(conn, in, []byte("{}"), p, i, deadline)
			return n, e
		}
		n, e := attempt()
		if path == "/lost" && e == nil || path == "/deny" && n != 403 || path == "/update" && n != 201 {
			t.Fatalf("%s %d %v", path, n, e)
		}
		query := Lookup{Operation: i.OperationId, Intent: resourcegate.IntentCommitment(i)}
		got, e := target.reconcile(ctx, query)
		if path == "/abort" {
			if e == nil || got.Application != nil || n > 0 {
				t.Fatal("failed transaction recovered as an effect")
			}
			continue
		}
		if e != nil || got.Application == nil || got.Application.Status != map[string]int{"/lost": 201, "/deny": 403, "/update": 201}[path] {
			t.Fatalf("%s reconciliation %v", path, e)
		}
		if path == "/lost" {
			lost = query
		}
		if _, e = attempt(); e == nil {
			t.Fatal("duplicate accepted")
		}
		query.Intent = deployment.SHA(nil)
		if _, e = target.reconcile(ctx, query); e == nil {
			t.Fatal("unrelated intent")
		}
	}
	// The two callers have independent mTLS identities and commitments but
	// share one resource-scoped idempotency key at the application.
	other := gatewayTarget{policy: p, tls: target.tls.Clone()}
	other.tls.Certificates = []tls.Certificate{{Certificate: [][]byte{secondDER}, PrivateKey: secondPriv, Leaf: secondCert}}
	actors := []*gatewayTarget{&target, &other}
	type outcome struct {
		index  int
		intent string
		status int
	}
	op := uuid.NewString()
	results := make(chan outcome, 2)
	ready := make(chan struct{})
	for index, tgt := range actors {
		go func() {
			id := &pb.ResourceIntent{OperationId: op, Method: "POST", Path: "/race", ProxyId: []string{"A", "B"}[index], BodySha256: deployment.SHA([]byte("{}")), BodyBytes: 2}
			in := httptest.NewRequest("POST", "/race", nil)
			in.Header.Set("X-Application-Authorization", "private")
			<-ready
			conn, e := tgt.dial(ctx)
			status := 0
			if e == nil {
				defer conn.Close()
				deadline := time.Now().Add(4 * time.Second)
				if conn.SetDeadline(deadline) == nil {
					status, _, _, _ = forward(conn, in, []byte("{}"), p, id, deadline)
				}
			}
			results <- outcome{index, resourcegate.IntentCommitment(id), status}
		}()
	}
	close(ready)
	won := 0
	for range 2 {
		select {
		case r := <-results:
			if r.status == 201 {
				won++
				query := Lookup{Operation: op, Intent: r.intent}
				if _, e := actors[r.index].reconcile(ctx, query); e != nil {
					t.Fatal("winner receipt unavailable")
				}
				if _, e := actors[1-r.index].reconcile(ctx, query); e == nil {
					t.Fatal("receipt leaked across gateway credentials")
				}
			}
		case <-time.After(10 * time.Second):
			t.Fatal("backend race timeout")
		}
	}
	if won != 1 {
		t.Fatalf("race winners: %d", won)
	}
	var effects, count int
	err = db.QueryRow("SELECT (SELECT count(*) FROM effects),(SELECT count(*) FROM nb_application.outcomes)").Scan(&effects, &count)
	if err != nil || effects != 3 || count != 4 || calls.Load() != 5 {
		t.Fatalf("%d committed, %d receipts, %d calls: %v", effects, count, calls.Load(), err)
	}
	return lost
}
