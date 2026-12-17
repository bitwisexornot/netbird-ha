// origins_test.go|proxy/backend/origins_test.go|rev 4.2.0
package backend

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
	"github.com/google/uuid"
)

// Each application and recipient has its own grants. Only the fixture owner
// can replace them. A change that races the business transaction must wait
// for the row lock held by the runtime's check in that transaction.
const originGrants = `
CREATE TABLE public.grants(operation uuid PRIMARY KEY, commitment text NOT NULL,
    can_write boolean NOT NULL, can_read boolean NOT NULL);
CREATE FUNCTION public.permits(uuid,text,boolean) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT CASE WHEN $3 THEN can_read ELSE can_write END
    FROM public.grants WHERE operation=$1 AND commitment=$2 FOR SHARE
    $$;
REVOKE ALL ON FUNCTION public.permits(uuid,text,boolean) FROM PUBLIC;
`

type originDuty struct {
	owner, runtime *sql.DB
}

func (d originDuty) grant(t *testing.T, ref Reference, write, read bool) {
	t.Helper()
	result, err := d.owner.Exec(`INSERT INTO public.grants AS current_grant VALUES($1,$2,$3,$4)
        ON CONFLICT(operation) DO UPDATE SET can_write=$3,can_read=$4
        WHERE current_grant.commitment=$2`, ref.Operation, ref.Commitment, write, read)
	if err != nil {
		t.Fatal(err)
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		t.Fatal("grant bound to another commitment", e)
	}
}

func permits(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, ref Reference, read bool) bool {
	var allowed bool
	return q.QueryRowContext(ctx, "SELECT public.permits($1,$2,$3)", ref.Operation, ref.Commitment, read).Scan(&allowed) == nil && allowed
}

func (d originDuty) current(ctx context.Context, ref Reference, read bool) bool {
	return permits(ctx, d.runtime, ref, read)
}

// Run as the postgres OS user in an isolated Debian guest. Each service pair
// owns a fresh cluster with only a private Unix socket. No TCP database
// listener, shared DSN, trust rule, or SET ROLE on a privileged connection.
func originCluster(t *testing.T, label string) (string, originDuty, originDuty) {
	t.Helper()
	const bin = "/usr/lib/postgresql/17/bin/"
	dir := t.TempDir()
	if len(dir) > 86 || strings.ContainsAny(dir, " '\\,\n") {
		t.Fatal("need a short, private temporary socket directory")
	}
	data := filepath.Join(dir, "data")
	run := func(program string, args ...string) {
		t.Helper()
		ctx, stop := context.WithTimeout(context.Background(), 90*time.Second)
		defer stop()
		if log, err := exec.CommandContext(ctx, bin+program, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", program, err, log)
		}
	}
	run("initdb", "-D", data, "--no-locale", "-E", "UTF8", "--auth-local=peer", "--auth-host=reject")
	config := func(file, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(data, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	app, target := "app_"+label, "target_"+label
	config("postgresql.auto.conf", "listen_addresses=''\nunix_socket_directories='"+dir+"'\nshared_buffers='8MB'\njit=off\n")
	config("pg_ident.conf", "duties postgres "+app+"\nduties postgres "+target+"\n")
	config("pg_hba.conf", "local all postgres peer\nlocal "+app+" "+app+" peer map=duties\nlocal "+target+" "+target+" peer map=duties\n")
	run("pg_ctl", "-D", data, "-l", filepath.Join(dir, "postgres.log"), "-w", "start")
	t.Cleanup(func() { run("pg_ctl", "-D", data, "-m", "fast", "-w", "stop") })
	connect := func(name, login string) *sql.DB {
		t.Helper()
		db, err := sql.Open("pgx", "host="+dir+" port=5432 dbname="+name+" user="+login+" sslmode=disable connect_timeout=5")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	admin := connect("postgres", "postgres")
	var systemID string
	if err := admin.QueryRow("SELECT system_identifier::text FROM pg_control_system()").Scan(&systemID); err != nil {
		t.Fatal(err)
	}
	install := func(role, ddl, grants string) originDuty {
		t.Helper()
		for _, statement := range []string{"CREATE ROLE " + role + " LOGIN", "CREATE DATABASE " + role,
			"REVOKE ALL ON DATABASE " + role + " FROM PUBLIC", "GRANT CONNECT ON DATABASE " + role + " TO " + role} {
			if _, err := admin.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
		owner := connect(role, "postgres")
		if _, err := owner.Exec(ddl + originGrants + "GRANT EXECUTE ON FUNCTION public.permits(uuid,text,boolean) TO " + role + ";" + strings.ReplaceAll(grants, "@role", role)); err != nil {
			t.Fatal(err)
		}
		runtime := connect(role, role)
		var restricted bool
		if err := runtime.QueryRow(`SELECT current_user=current_database() AND NOT rolsuper AND
            NOT has_table_privilege('public.grants','UPDATE') FROM pg_roles WHERE rolname=current_user`).Scan(&restricted); err != nil || !restricted {
			t.Fatal("runtime duty", role, err)
		}
		return originDuty{owner, runtime}
	}
	source := install(app, Schema+OutboxSchema, `
        GRANT USAGE ON SCHEMA nb_application TO @role;
        GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA nb_application TO @role;`)
	dest := install(target, RecipientSchema+"CREATE TABLE public.effects(operation uuid, command bytea);", `
        GRANT USAGE ON SCHEMA nb_recipient TO @role;
        GRANT SELECT, INSERT ON nb_recipient.deliveries TO @role;
        GRANT INSERT ON public.effects TO @role;`)
	return systemID, source, dest
}

type originEndpoint struct {
	name, host, leaf string
	addr             netip.AddrPort
	roots            *x509.CertPool
	connects         atomic.Int32
}

// The two hops of each origin have distinct TLS owners. Count accepted
// connections before the first TLS record, even if HTTP is never reached.
func originListener(t *testing.T, name string, clients *x509.CertPool, handler func(string) http.Handler) *originEndpoint {
	t.Helper()
	pub, caKey := testKey(t)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " issuer"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(nil, ca, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pub, key := testKey(t)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{name},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err = x509.CreateCertificate(nil, leaf, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(nil)
	e := &originEndpoint{name: name, leaf: deployment.SHA(der), roots: x509.NewCertPool(),
		addr: netip.MustParseAddrPort(s.Listener.Addr().String())}
	e.roots.AddCert(ca)
	e.host = net.JoinHostPort(name, strconv.Itoa(int(e.addr.Port())))
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			e.connects.Add(1)
		}
	}
	s.Config.Handler = handler(e.host)
	s.Config.ReadHeaderTimeout, s.Config.MaxHeaderBytes = 2*time.Second, 8192
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: clients, SessionTicketsDisabled: true}
	s.StartTLS()
	t.Cleanup(s.Close)
	return e
}

// The recipient has committed when Receiver attempts to write its signed
// confirmation. Capture the disposition for comparison, drop every byte and
// let the real HTTPS client observe the connection loss.
type lostConfirmation struct {
	discardReply
	lost chan<- []byte
}

func (w lostConfirmation) Write(data []byte) (int, error) {
	select {
	case w.lost <- bytes.Clone(data):
	default:
		return 0, ErrUnavailable
	}
	return w.discardReply.Write(data)
}

type originPair struct {
	systemID    string
	app, target originDuty
	front, back *originEndpoint
	client      *http.Client
	sender      Sender
	policy      resourcegate.Policy
	lost        chan []byte
	writes      atomic.Int32
}

func newOriginPair(t *testing.T, label, site string) *originPair {
	t.Helper()
	f := &originPair{lost: make(chan []byte, 1)}
	f.systemID, f.app, f.target = originCluster(t, label)
	entry, gateways := clientIdentity(t)
	hop, senders := clientIdentity(t)
	appPub, appKey := testKey(t)
	targetPub, targetKey := testKey(t)
	f.policy = resourcegate.Policy{ReceiptKey: hex.EncodeToString(appPub)}
	j := Journal{Deployment: site, Resource: uuid.NewString(), GatewaySHA256: deployment.SHA(entry.Leaf.Raw), DB: f.app.runtime, Key: appKey}
	out := Outbox{Journal: j, Destination: uuid.NewString(), Verifier: targetPub}
	f.front = originListener(t, label+".example", gateways, func(host string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != host || r.TLS == nil || r.TLS.ServerName != label+".example" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.RequestURI == StatusPath {
				j.ServeStatus(w, r)
				return
			}
			if r.Method != http.MethodPost || r.RequestURI != "/issue" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			command, err := io.ReadAll(io.LimitReader(r.Body, 257))
			if err != nil || len(command) > 256 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			expires, err := strconv.ParseInt(one(r, "X-NetBranch-Expires-Ms"), 10, 64)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			c, err := out.Enqueue(r, command, func(ctx context.Context, tx *sql.Tx, proposed []byte) (int, error) {
				d := Delivery{Deployment: site, Resource: j.Resource, Destination: out.Destination, Command: proposed,
					ExpiresMS: expires, Operation: one(r, "X-NetBranch-Backend-Operation"), Intent: one(r, "X-NetBranch-Intent")}
				if !permits(ctx, tx, Reference{d.Operation, d.Commitment()}, false) {
					return http.StatusForbidden, nil
				}
				return http.StatusAccepted, nil
			})
			if err != nil {
				w.WriteHeader(http.StatusConflict)
				return
			}
			w.Header().Set("X-NetBranch-Receipt", c.Receipt)
			w.WriteHeader(c.Status)
		})
	})
	f.client = &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DisableKeepAlives: true, DisableCompression: true,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: f.front.roots,
				ServerName: f.front.name, Certificates: []tls.Certificate{entry},
				VerifyConnection: func(state tls.ConnectionState) error {
					if state.DidResume || len(state.VerifiedChains) == 0 || deployment.SHA(state.PeerCertificates[0].Raw) != f.front.leaf {
						return ErrUnavailable
					}
					return nil
				}},
		},
	}
	f.back = originListener(t, "recipient."+label+".example", senders, func(host string) http.Handler {
		h := Receiver{Host: host, Current: f.target.current,
			Recipient: Recipient{Deployment: site, Resource: j.Resource, Destination: out.Destination,
				SenderLeaf: deployment.SHA(hop.Leaf.Raw), Sender: appPub, Key: targetKey, DB: f.target.runtime},
			Execute: func(ctx context.Context, tx *sql.Tx, d Delivery) (bool, error) {
				if !permits(ctx, tx, Reference{d.Operation, d.Commitment()}, false) {
					return false, nil
				}
				_, err := tx.ExecContext(ctx, "INSERT INTO public.effects VALUES ($1,$2)", d.Operation, d.Command)
				return true, err
			}}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.RequestURI == DispatchPath {
				f.writes.Add(1)
				h.ServeHTTP(lostConfirmation{discardReply{w}, f.lost}, r)
				panic(http.ErrAbortHandler)
			}
			h.ServeHTTP(w, r)
		})
	})
	f.sender = Sender{Outbox: out, Address: f.back.addr, Name: f.back.name, Leaf: f.back.leaf,
		Roots: f.back.roots, Identity: hop, Current: f.app.current}
	return f
}

func (f *originPair) admission(t *testing.T, id string, d Delivery, lookup bool) string {
	t.Helper()
	method, path, want := http.MethodPost, "/issue", http.StatusAccepted
	var body io.Reader = bytes.NewReader(d.Command)
	if lookup {
		method, path, want, body = http.MethodGet, StatusPath, http.StatusNoContent, nil
	}
	req, err := http.NewRequestWithContext(t.Context(), method, "https://"+f.front.addr.String()+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = f.front.host
	req.Header.Set("X-NetBranch-Backend-Operation", d.Operation)
	req.Header.Set("X-NetBranch-Intent", d.Intent)
	if !lookup {
		req.Header.Set("X-NetBranch-Operation-ID", id)
		req.Header.Set("X-NetBranch-Expires-Ms", strconv.FormatInt(d.ExpiresMS, 10))
	}
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	receipt := res.Header.Get("X-NetBranch-Receipt")
	outcome, err := f.policy.VerifyReceipt(d.Operation, d.Intent, receipt)
	if err != nil || res.StatusCode != want || outcome.Status != http.StatusAccepted ||
		res.TLS == nil || lookup && (!res.Close || res.Header.Get("Cache-Control") != "no-store") {
		t.Fatalf("%s %s got %d, want %d on the pinned origin with an admission receipt: %v", method, path, res.StatusCode, want, err)
	}
	return receipt
}

type originAttempt struct {
	delivery Delivery
	receipt  string
	lost     Confirmation
}

func (f *originPair) interrupt(t *testing.T, id string) originAttempt {
	t.Helper()
	ctx := t.Context()
	out := f.sender.Outbox
	j := out.Journal
	d := Delivery{Deployment: j.Deployment, Resource: j.Resource, Destination: out.Destination,
		Operation: resourcegate.BackendOperation(j.Deployment, j.Resource, id),
		Command:   []byte("publish " + f.front.name), Intent: deployment.SHA([]byte(f.front.name + "/" + id)),
		ExpiresMS: time.Now().Add(4900 * time.Millisecond).UnixMilli()}
	ref := Reference{d.Operation, d.Commitment()}
	f.target.grant(t, ref, true, false)
	f.app.grant(t, ref, true, false)
	receipt := f.admission(t, id, d, false)
	f.app.grant(t, ref, false, false)
	if _, err := f.sender.Dispatch(ctx, d.Operation, d.Intent); err == nil || f.back.connects.Load() != 0 {
		t.Fatal("withdrawn sender reached the recipient")
	}
	record, err := out.History(ctx, d.Operation, d.Intent)
	if err != nil || record.Claimed || record.Confirmation != nil || record.Commitment != ref.Commitment {
		t.Fatal("denied dispatch consumed the claim", err)
	}
	f.app.grant(t, ref, true, false)
	if _, err = f.sender.Dispatch(ctx, d.Operation, d.Intent); err == nil {
		t.Fatal("lost response produced a confirmation")
	}
	var lost Confirmation
	select {
	case data := <-f.lost:
		if !exactJSON(data, &lost) || !lost.verify(out.Verifier, ref.Commitment) || lost.Disposition != "applied" {
			t.Fatal("missing signed disposition at interruption")
		}
	default:
		t.Fatal("dispatch did not reach the committed reply", f.back.connects.Load(), f.writes.Load())
	}
	record, err = out.History(ctx, d.Operation, d.Intent)
	if err != nil || !record.Claimed || record.Confirmation != nil || record.Commitment != ref.Commitment {
		t.Fatal("ambiguous delivery was not fenced", err)
	}
	// The sender is still approved. Only its durable claim prevents another send.
	if _, err = f.sender.Dispatch(ctx, d.Operation, d.Intent); err == nil || f.back.connects.Load() != 1 ||
		!f.app.current(ctx, ref, false) || time.Now().UnixMilli() >= d.ExpiresMS {
		t.Fatal("failed to prove redelivery was fenced during live write authority")
	}
	f.target.grant(t, ref, false, false)
	f.app.grant(t, ref, false, false)
	if _, err = f.sender.Reconcile(ctx, d.Operation, d.Intent); err == nil || f.back.connects.Load() != 1 {
		t.Fatal("lookup with no local read permission reached the recipient")
	}
	return originAttempt{d, receipt, lost}
}

func (f *originPair) recoverReceipt(t *testing.T, id string, attempt originAttempt) {
	t.Helper()
	ctx := t.Context()
	d := attempt.delivery
	ref := Reference{d.Operation, d.Commitment()}
	if time.Now().UnixMilli() <= d.ExpiresMS {
		t.Fatal("write deadline has not passed")
	}
	f.app.grant(t, ref, false, true)
	if _, err := f.sender.Reconcile(ctx, d.Operation, d.Intent); err == nil || f.back.connects.Load() != 2 {
		t.Fatal("recipient must independently authorize the lookup")
	}
	f.target.grant(t, ref, false, true)
	result, err := f.sender.Reconcile(ctx, d.Operation, d.Intent)
	if err != nil || result.Disposition != "applied" || !bytes.Equal(attempt.lost.Signature, result.Signature) {
		t.Fatal("original recipient disposition unavailable", err)
	}
	if f.admission(t, id, d, true) != attempt.receipt {
		t.Fatal("application admission receipt changed")
	}
	record, err := f.sender.Outbox.History(ctx, d.Operation, d.Intent)
	if err != nil || record.Confirmation == nil || !bytes.Equal(record.Confirmation.Signature, result.Signature) {
		t.Fatal("confirmation not retained by application", err)
	}
	if _, err = f.sender.Dispatch(ctx, d.Operation, d.Intent); err == nil || f.back.connects.Load() != 3 ||
		f.front.connects.Load() != 2 || f.writes.Load() != 1 {
		t.Fatal("readback caused another write or an unaccounted connection")
	}
	var exact bool
	if err = f.target.owner.QueryRow(`SELECT (SELECT count(*) FROM public.effects)=1
        AND (SELECT count(*) FROM nb_recipient.deliveries)=1
        AND EXISTS(SELECT FROM public.effects e JOIN nb_recipient.deliveries r USING(operation)
        WHERE operation=$1 AND e.command=$2 AND r.commitment=$3 AND r.signature=$4 AND r.disposition='applied')`,
		d.Operation, d.Command, ref.Commitment, result.Signature).Scan(&exact); err != nil || !exact {
		t.Fatal("target effect and receipt disagree", err)
	}
	t.Logf("%s: 1 admission, 1 committed effect, 0 reply bytes released, 1 denied and 1 authorized recipient lookup, original signatures retained", f.front.name)
}

// TestIndependentOrigins covers the application boundary in one guest.
// The upstream proxy decision, overlay and resolver paths have separate tests.
func TestIndependentOrigins(t *testing.T) {
	if !*deliveryPG {
		t.Skip("requires disposable PostgreSQL 17 clusters under the postgres OS account")
	}
	site, id := uuid.NewString(), uuid.NewString()
	a := newOriginPair(t, "alpha", site)
	b := newOriginPair(t, "bravo", site)
	if a.systemID == b.systemID || a.front.leaf == b.front.leaf || a.back.leaf == b.back.leaf {
		t.Fatal("origin owners are not independent")
	}
	// Reuse the external request ID across resources. The second origin
	// must operate normally throughout the first origin's withdrawal.
	first := a.interrupt(t, id)
	second := b.interrupt(t, id)
	d := first.delivery
	if _, err := b.policy.VerifyReceipt(d.Operation, d.Intent, first.receipt); err == nil ||
		first.lost.verify(b.sender.Outbox.Verifier, d.Commitment()) || d.Operation == second.delivery.Operation {
		t.Fatal("cross-origin operation or signature accepted")
	}
	if _, err := b.sender.Outbox.History(t.Context(), d.Operation, d.Intent); err == nil {
		t.Fatal("unrelated origin can read another application's outcome")
	}
	// Only read duties will be granted after the original write windows.
	time.Sleep(time.Until(time.UnixMilli(max(d.ExpiresMS, second.delivery.ExpiresMS) + 1)))
	b.recoverReceipt(t, id, second)
	a.recoverReceipt(t, id, first)
}
