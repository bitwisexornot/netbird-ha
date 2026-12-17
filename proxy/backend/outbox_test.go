// outbox_test.go|proxy/backend/outbox_test.go|rev 4.2.0
package backend

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"flag"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
)

var deliveryPG = flag.Bool("delivery-local-pg", false, "requires private empty netbranch_queue_test and netbranch_target_test PostgreSQL databases")

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func state(t *testing.T, name, ddl string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", "host=/var/run/postgresql dbname="+name+" sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err = db.Exec(ddl); err != nil {
		t.Fatal(err)
	}
	return db
}

func clientIdentity(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	public, key := testKey(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(16), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(nil, template, template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	trust := x509.NewCertPool()
	trust.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, trust
}

func runReceiver(t *testing.T, service Receiver, identity tls.Certificate, pool *x509.CertPool) func(string, any, int) Confirmation {
	t.Helper()
	srv := httptest.NewUnstartedServer(service)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	client := srv.Client()
	tc := client.Transport.(*http.Transport).TLSClientConfig
	tc.Certificates = []tls.Certificate{identity}
	tc.ServerName = "example.com"
	return func(path string, value any, want int) Confirmation {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = service.Host
		r.Header.Set("Content-Type", "application/json")
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		wire, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" || !res.Close {
			t.Fatalf("recipient %s wanted status %d, got %d, close %v err %v", path, want, res.StatusCode, res.Close, err)
		}
		var c Confirmation
		if want == 200 && !exactJSON(wire, &c) || want != 200 && len(wire) != 0 {
			t.Fatal("unexpected receipt response")
		}
		return c
	}
}

func TestDurableDelivery(t *testing.T) {
	if !*deliveryPG {
		t.Skip("requires two disposable PostgreSQL writers")
	}
	from := state(t, "netbranch_queue_test", Schema+OutboxSchema)
	to := state(t, "netbranch_target_test", RecipientSchema+"CREATE TABLE effects(payload bytea)")
	sender, sendKey := testKey(t)
	verifier, recipientKey := testKey(t)
	entry, trust := clientIdentity(t)
	dispatch, dispatchTrust := clientIdentity(t)
	j := Journal{DB: from, Deployment: uuid.NewString(), Resource: uuid.NewString(), GatewaySHA256: deployment.SHA(entry.Leaf.Raw), Key: sendKey}
	out := Outbox{Journal: j, Destination: uuid.NewString(), Verifier: verifier}
	recipient := Recipient{DB: to, Deployment: j.Deployment, Resource: j.Resource, Destination: out.Destination, Sender: sender, SenderLeaf: deployment.SHA(dispatch.Leaf.Raw), Key: recipientKey}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.RequestURI != "/notice" {
			w.WriteHeader(404)
			return
		}
		c, e := out.Enqueue(r, []byte("issued"), func(_ context.Context, _ *sql.Tx, b []byte) (int, error) {
			if string(b) != "issued" || one(r, "X-Application-Authorization") != "granted" {
				return 403, nil
			}
			return 202, nil
		})
		if e != nil {
			w.WriteHeader(409)
			return
		}
		w.Header().Set("X-NetBranch-Receipt", c.Receipt)
		w.WriteHeader(c.Status)
	})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trust}
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{entry}
	ctx := context.Background()
	var current atomic.Bool
	receiver := Receiver{Recipient: recipient, Host: "example.com:8443",
		Current: func(context.Context, Reference, bool) bool { return current.Load() },
		Execute: func(ctx context.Context, tx *sql.Tx, d Delivery) (bool, error) {
			// Withdraw after business execution, before response release.
			current.Store(false)
			_, err := tx.ExecContext(ctx, "INSERT INTO effects VALUES($1)", d.Command)
			return true, err
		},
	}
	send := runReceiver(t, receiver, dispatch, dispatchTrust)
	for _, mode := range []string{"denied", "applied", "refused", "interrupted", "network"} {
		id := uuid.NewString()
		operation := resourcegate.BackendOperation(j.Deployment, j.Resource, id)
		intent := deployment.SHA([]byte("bounded:" + id))
		submit := func(want int) {
			r, e := http.NewRequestWithContext(ctx, "POST", server.URL+"/notice", nil)
			if e != nil {
				t.Fatal(e)
			}
			r.Header.Set("X-NetBranch-Operation-ID", id)
			r.Header.Set("X-NetBranch-Backend-Operation", operation)
			r.Header.Set("X-NetBranch-Intent", intent)
			r.Header.Set("X-NetBranch-Expires-Ms", strconv.FormatInt(time.Now().Add(4800*time.Millisecond).UnixMilli(), 10))
			if mode != "denied" {
				r.Header.Set("X-Application-Authorization", "granted")
			}
			res, e := client.Do(r)
			if e != nil {
				t.Fatal(e)
			}
			_ = res.Body.Close()
			if res.StatusCode != want {
				t.Fatalf("%s: expected %d got %d", mode, want, res.StatusCode)
			}
		}
		if mode == "denied" {
			submit(403)
			if _, e := out.Claim(ctx, operation, intent); e == nil {
				t.Fatal("dispatch despite refusal")
			}
			continue
		}
		submit(202)
		submit(409)
		before, e := out.History(ctx, operation, intent)
		if e != nil || before.Claimed || before.Confirmation != nil {
			t.Fatal("admission presented as final")
		}
		if _, e := out.Claim(ctx, operation, deployment.SHA(nil)); e == nil {
			t.Fatal("unrelated intent")
		}
		d, e := out.Claim(ctx, operation, intent)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = out.Claim(ctx, operation, intent); e == nil {
			t.Fatal("second dispatch admitted")
		}
		pending, e := out.History(ctx, operation, intent)
		if e != nil || !pending.Claimed || pending.Confirmation != nil || pending.Commitment != d.Commitment() {
			t.Fatal("cannot recover pending commitment")
		}
		var calls atomic.Int32
		effect := func(ctx context.Context, tx *sql.Tx, command []byte) (bool, error) {
			calls.Add(1)
			_, err := tx.ExecContext(ctx, "INSERT INTO effects VALUES($1)", command)
			return mode == "applied", err
		}
		other := d
		other.Command = []byte("changed")
		if _, e = recipient.Apply(ctx, other, effect); e == nil {
			t.Fatal("command substitution")
		}
		other = d
		other.Destination = uuid.NewString()
		if _, e = recipient.Apply(ctx, other, effect); e == nil {
			t.Fatal("retargeted")
		}
		if mode == "interrupted" {
			if _, e = recipient.Lookup(ctx, operation, d.Commitment()); e == nil {
				t.Fatal("missing receipt accepted")
			}
			continue
		}
		if mode == "network" {
			ref := Reference{Operation: operation, Commitment: d.Commitment()}
			current.Store(true)
			send(DispatchPath+"/v1", d, 404)
			send(ConfirmationPath+"/v1", ref, 404)
			if !current.Load() {
				t.Fatal("obsolete route reached recipient")
			}
			send(DispatchPath, d, 404)
			if current.Load() {
				t.Fatal("recipient failed before business transaction")
			}
			send(ConfirmationPath, ref, 404)
			current.Store(true)
			send(DispatchPath, d, 404)
			send(ConfirmationPath, map[string]string{"unknown": "bad"}, 400)
			reply := send(ConfirmationPath, ref, 200)
			if reply.Disposition != "applied" || out.Confirm(ctx, operation, intent, ref.Commitment, reply) != nil {
				t.Fatal("lost response not reconciled")
			}
			changed := recipient
			changed.SenderLeaf = j.GatewaySHA256
			if _, err := changed.Lookup(ctx, operation, ref.Commitment); err == nil {
				t.Fatal("new leaf retrieved old disposition")
			}
			changed = recipient
			changed.Sender, _ = testKey(t)
			if _, err := changed.Lookup(ctx, operation, ref.Commitment); err == nil {
				t.Fatal("new sender retrieved old disposition")
			}
			continue
		}
		// Two independently executing consumers race. Drop the original answer.
		started := time.Now()
		budget := time.Until(time.UnixMilli(d.ExpiresMS))
		answers := make(chan error, 2)
		for range 2 {
			go func() { _, e := recipient.Apply(ctx, d, effect); answers <- e }()
		}
		if first, second := <-answers, <-answers; (first == nil) == (second == nil) || calls.Load() != 1 {
			var retained int
			err := to.QueryRow("SELECT count(*) FROM nb_recipient.deliveries WHERE operation=$1", operation).Scan(&retained)
			t.Fatalf("recipient duplicate trial %s: accepted=%t,%t callbacks=%d retained=%d read_error=%v budget=%v elapsed=%v",
				mode, first == nil, second == nil, calls.Load(), retained, err, budget, time.Since(started))
		}
		if _, e = recipient.Lookup(ctx, operation, other.Commitment()); e == nil {
			t.Fatal("wrong commitment recovered")
		}
		recovered, e := recipient.Lookup(ctx, operation, d.Commitment())
		if e != nil || recovered.Disposition != mode {
			t.Fatal("historical outcome unavailable")
		}
		if out.Confirm(ctx, operation, intent, d.Commitment(), recovered) != nil {
			t.Fatal("first confirmation failed")
		}
		if out.Confirm(ctx, operation, intent, d.Commitment(), recovered) != nil {
			t.Fatal("cannot confirm identical disposition")
		}
		recovered.Signature[0] ^= 1
		if out.Confirm(ctx, operation, intent, d.Commitment(), recovered) == nil {
			t.Fatal("substituted evidence")
		}
	}
	var queued, claimed, confirmed, effects int
	if e := from.QueryRow("SELECT (SELECT count(*) FROM nb_application.outbox),(SELECT count(*) FROM nb_application.dispatches),(SELECT count(*) FROM nb_application.confirmations)").Scan(&queued, &claimed, &confirmed); e != nil || queued != 4 || claimed != 4 || confirmed != 3 {
		t.Fatal("sender counts", e, queued, claimed, confirmed)
	}
	if e := to.QueryRow("SELECT count(*) FROM effects").Scan(&effects); e != nil || effects != 2 {
		t.Fatal("unexpected target effects", e, effects)
	}
	t.Run("sender-after-commit", func(t *testing.T) { exerciseSender(t, out, recipient, entry, dispatch, dispatchTrust) })
}
