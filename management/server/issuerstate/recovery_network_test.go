// recovery_network_test.go|management/server/issuerstate/recovery_network_test.go|rev 4.2.0
package issuerstate

import (
	"bufio"

	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/google/uuid"
)

var recoveryNetworkRole = flag.String("issuer-network-role", "", "isolated two-guest recovery role: prepare, sender, reader")
var recoveryNetworkDir = flag.String("issuer-network-dir", "", "absolute protected test fixture directory")
var recoveryNetworkClientDir = flag.String("issuer-network-client-dir", "", "receiver's absolute protected fixture directory (prepare only)")
var recoveryNetworkBind = flag.String("issuer-network-bind", "", "isolated sender IP:port (prepare only)")
var recoveryNetworkSource = flag.String("issuer-network-source", "", "isolated receiver source IP (prepare only)")

const networkPages = 4096
const networkEvents = networkPages * 32

type networkFixture struct {
	Config  Config `json:"reader"`
	Started int64  `json:"fixture_time_ms"`
	Anchor  string `json:"deployment_digest"`
	Keyset  string `json:"keyset_digest"`
}

func readFixture[T any](t *testing.T, name string) T {
	t.Helper()
	var v T
	data, err := transport.ReadFile(name, false)
	if err != nil || transport.Decode(data, &v) != nil {
		t.Fatalf("invalid test fixture %s", filepath.Base(name))
	}
	return v
}

func writeFixture(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func marshalFixture(t *testing.T, object any) []byte {
	t.Helper()
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func prepareRecoveryNetwork(t *testing.T, dir string) {
	// Preparation runs in the disposable sender guest. Copy only client/
	// to the receiver. Never install these credentials in a service root.
	addr, e := netip.ParseAddrPort(*recoveryNetworkBind)
	src, e2 := netip.ParseAddr(*recoveryNetworkSource)
	clientDir := *recoveryNetworkClientDir
	if e != nil || e2 != nil || !addr.Addr().IsPrivate() || !src.IsPrivate() || addr.Addr() == src || !filepath.IsAbs(clientDir) || filepath.Clean(clientDir) != clientDir {
		t.Fatal("two distinct isolated private network addresses required")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	client := filepath.Join(dir, "client")
	server := filepath.Join(dir, "server")
	must(os.Mkdir(dir, 0700))
	must(os.Mkdir(client, 0700))
	must(os.Mkdir(server, 0700))
	key := func() *ecdsa.PrivateKey { k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); must(e); return k }
	start := time.Now().Add(-5 * time.Minute)
	end := time.Now().Add(3 * time.Hour)
	template := func(n int64, name string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: name}, NotBefore: start, NotAfter: end, BasicConstraintsValid: true}
	}
	ca := template(1, "Disposable recovery test CA")
	ca.IsCA = true
	ca.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	caKey := key()
	cert, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	must(err)
	ca, e = x509.ParseCertificate(cert)
	must(e)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	crl, e := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: start, NextUpdate: end}, ca, caKey)
	must(e)
	leaf := func(n int64, folder string, serverSide bool) string {
		k := key()
		cert := template(n, "Disposable recovery leaf")
		cert.KeyUsage = x509.KeyUsageDigitalSignature
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		if serverSide {
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			cert.DNSNames = []string{"issuer.example"}
		}
		raw, e := x509.CreateCertificate(rand.Reader, cert, ca, &k.PublicKey, caKey)
		must(e)
		private, e := x509.MarshalPKCS8PrivateKey(k)
		must(e)
		writeFixture(t, filepath.Join(folder, "leaf.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
		writeFixture(t, filepath.Join(folder, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
		clear(private)
		writeFixture(t, filepath.Join(folder, "ca.pem"), caPEM)
		writeFixture(t, filepath.Join(folder, "crl.pem"), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl}))
		return transport.SHA256(raw)
	}
	serverPin, clientPin := leaf(2, server, true), leaf(3, client, false)
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	defer clear(priv)
	writeFixture(t, filepath.Join(server, "signing.seed"), priv.Seed())
	f := networkFixture{Started: nowMS() - 5000, Anchor: transport.SHA256([]byte(uuid.NewString())), Keyset: transport.SHA256([]byte(uuid.NewString()))}
	f.Config = Config{Scope: sample(), UncertaintyMS: 1000, FloorFile: filepath.Join(clientDir, "floor.json"), Transport: transport.Config{
		Address: addr.String(), SourceIP: src.String(), Host: fmt.Sprintf("issuer.example:%d", addr.Port()), CAFile: filepath.Join(clientDir, "ca.pem"), CRLFile: filepath.Join(clientDir, "crl.pem"), CertFile: filepath.Join(clientDir, "leaf.pem"), KeyFile: filepath.Join(clientDir, "key.pem"), ClientSHA256: clientPin, ServerSHA256: serverPin, SigningKey: hex.EncodeToString(pub), SigningSHA256: transport.SHA256(pub), CRLFloor: 1}}
	for _, folder := range []string{server, client} {
		writeFixture(t, filepath.Join(folder, "fixture.json"), marshalFixture(t, f))
	}
	floor := Floor{f.Config.Scope, f.Anchor, 0, Zero, 0, 9, f.Keyset, f.Started + time.Hour.Milliseconds()}
	writeFixture(t, filepath.Join(client, "floor.json"), marshalFixture(t, floor))
	t.Log("prepared disposable mTLS materials and signed-stream scope; copy only client directory to receiver")
}

// Model a fixed journal from independent sender inputs. The receiver has no
// private signing key and uses the production network verifier. The prefix
// consists of commissioning, 33 active generations and one retired generation.
func (f networkFixture) transcript() ([]Event, map[string]Entitlement) {
	s := f.Config.Scope
	rows := make([]Event, 0, 35)
	views := make(map[string]Entitlement)
	push := func(e Event) {
		n := len(rows) + 1
		e.Cursor = int64(n)
		e.Previous = Zero
		if n > 1 {
			e.Previous = rows[n-2].Digest
		}
		e.ID = fmt.Sprintf("50000000-0000-4000-8000-%012x", n)
		e.OperationID = fmt.Sprintf("60000000-0000-4000-8000-%012x", n)
		e.Effective = f.Started
		e.Revision = 1
		e.Digest = e.hash(s)
		rows = append(rows, e)
	}
	push(Event{Scope: "application", Reason: "commissioned", Target: s.StreamID})
	for i := 1; i <= 34; i++ {
		who := fmt.Sprintf("40000000-0000-4000-8000-%012x", i)
		digest := transport.Hash(domain, "entitlement", s.OrgID, who, "0", "0", "true", "")
		e := Event{Scope: "generation", Reason: "issued", Subject: &who, Target: transport.SHA256([]byte(who)), Group: &digest, Horizon: f.Started + time.Hour.Milliseconds(), Complete: true}
		if i == 34 {
			e.Reason = "bearer_retired"
			e.Complete = false
		} else {
			views[who] = Entitlement{who, 1, digest, 0, true, 0, []Member{}}
		}
		push(e)
	}
	return rows, views
}

// persistFixture is the test sender's immutable operation journal. It records
// before a reply, so the intentionally dropped reply leaves the same receipt
// for the next process. The producer does not rely on the reader's claims.
func persistFixture(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	n, err := f.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if x := f.Close(); err == nil {
		err = x
	}
	if err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

type recoverySender struct {
	fixture         networkFixture
	prefix          []Event
	entitlements    map[string]Entitlement
	series          *recoverySeries
	dir, snapshotID string
	partial         bool
	acknowledged    int64
	key             ed25519.PrivateKey
}

// reply is sequential by design: this independent sender has one enrolled
// receiver. The production verifier's context, HTTP limits and durable worker
// remain unmodified. A partial body's declared digest and signature are valid
// only for the complete body, and no partial response can advance the reader.
func (s *recoverySender) handle(conn *tls.Conn) error {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return err
	}
	if err := conn.Handshake(); err != nil {
		return err
	}
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != "http/1.1" || len(state.PeerCertificates) != 1 || transport.SHA256(state.PeerCertificates[0].Raw) != s.fixture.Config.Transport.ClientSHA256 {
		return ErrDenied
	}
	req, err := http.ReadRequest(bufio.NewReaderSize(conn, 4096))
	if err != nil {
		return err
	}
	defer req.Body.Close()
	if req.Method != "POST" || req.Host != s.fixture.Config.Transport.Host || req.ContentLength < 1 || req.ContentLength > 4096 || len(req.TransferEncoding) != 0 {
		return ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, 4097))
	if err != nil || len(raw) != int(req.ContentLength) || raw[len(raw)-1] != '\n' {
		return ErrInvalid
	}
	var q struct {
		Scope
		Params json.RawMessage `json:"params"`
	}
	if transport.Decode(raw, &q) != nil || q.Scope != s.fixture.Config.Scope {
		return ErrInvalid
	}
	scope := q.Scope
	head := cursor{int64(len(s.prefix)), s.prefix[len(s.prefix)-1].Digest}
	if req.URL.Path == "/private/snapshot" || s.snapshotID != "" {
		head = s.series.head
	}
	// Deliberately account for a small bounded guest clock difference.
	// The receiver's production margin and expiry checks are unchanged.
	now := nowMS() - 500
	response := reply{Scope: scope, Checkpoint: Checkpoint{head.Cursor, head.Digest, now, now + 14000}}
	partial := false
	switch req.URL.Path {
	case "/private/poll":
		var p struct {
			cursor
			Limit int `json:"limit"`
		}
		if transport.Decode(q.Params, &p) != nil || p.Limit != 64 {
			return ErrInvalid
		}
		switch {
		case p.cursor == head:
			response.Events = json.RawMessage("[]")
		case p.Cursor == 0 && p.Digest == Zero && s.snapshotID == "":
			response.Events, _ = json.Marshal(s.prefix)
		default:
			return ErrGap
		}
	case "/private/ack":
		var a acknowledgment
		if transport.Decode(q.Params, &a) != nil || !validUUID(a.OperationID) || a.cursor != head {
			return ErrGap
		}
		path := filepath.Join(s.dir, fmt.Sprintf("ack-%d.json", a.Cursor))
		r := receipt{a, now}
		existing, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			data, e := json.Marshal(r)
			if e != nil {
				return e
			}
			if e = persistFixture(path, data); e != nil {
				return e
			}
			s.acknowledged = a.Cursor
			if a.Cursor == networkEvents {
				return nil
			} // commit acknowledgment, interrupt its reply
		} else if err != nil || transport.Decode(existing, &r) != nil || r.acknowledgment != a {
			return ErrGap
		}
		s.acknowledged = a.Cursor
		response.Receipt, _ = json.Marshal(r)
	case "/private/snapshot":
		var p requestedPage
		if transport.Decode(q.Params, &p) != nil || !validUUID(p.ID) || p.Page < 0 || p.Page >= networkPages {
			return ErrInvalid
		}
		if s.snapshotID == "" {
			if p.Page != 0 {
				return ErrGap
			}
			if err := persistFixture(filepath.Join(s.dir, "snapshot-id"), []byte(p.ID)); err != nil {
				return err
			}
			s.snapshotID = p.ID
		}
		if p.ID != s.snapshotID {
			return ErrGap
		}
		response.Snapshot, _ = json.Marshal(s.series.page(p.ID, p.Page))
		if !s.partial && p.Page == 1 {
			partial = true
			s.partial = true
			if err := persistFixture(filepath.Join(s.dir, "partial"), []byte("1")); err != nil {
				return err
			}
		}
	case "/private/entitlements":
		var v struct {
			Subject  string `json:"subject"`
			Revision int64  `json:"revision"`
		}
		if transport.Decode(q.Params, &v) != nil {
			return ErrInvalid
		}
		e, ok := s.entitlements[v.Subject]
		if !ok || e.Revision != v.Revision || s.acknowledged < networkEvents && v.Subject != unbox(s.prefix[33].Subject) {
			_, err := io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return err
		}
		response.Entitlements, _ = json.Marshal(e)
	default:
		return ErrInvalid
	}
	body, err := json.Marshal(response)
	if err != nil {
		return err
	}
	body = append(body, '\n')
	cfg := s.fixture.Config.Transport
	message := "WAVE-EXCHANGE\n" + req.URL.Path + "\n" + cfg.ClientSHA256 + "\n" + transport.SHA256(raw) + "\n" + transport.SHA256(body) + "\n"
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, []byte(message)))
	_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Type: application/json\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-WAVE-Signing-Key: %s\r\nX-WAVE-Content-SHA256: %s\r\nX-WAVE-Signature: %s\r\n\r\n", len(body), cfg.SigningSHA256, transport.SHA256(body), sig)
	if err != nil {
		return err
	}
	if partial {
		body = body[:len(body)/2]
	}
	_, err = conn.Write(body)
	return err
}

func runRecoverySender(t *testing.T, dir string) {
	f := readFixture[networkFixture](t, filepath.Join(dir, "fixture.json"))
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "leaf.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := transport.ReadFile(filepath.Join(dir, "ca.pem"), false)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("fixture CA")
	}
	seed, err := transport.ReadFile(filepath.Join(dir, "signing.seed"), true)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatal("fixture signer")
	}
	key := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	defer clear(key)
	if hex.EncodeToString(key[32:]) != f.Config.Transport.SigningKey {
		t.Fatal("signer key pin")
	}
	rows, views := f.transcript()
	s := recoverySender{fixture: f, prefix: rows, entitlements: views, series: newRecoverySeries(f.Config.Scope, rows, networkPages), dir: dir, key: key}
	if raw, err := os.ReadFile(filepath.Join(dir, "snapshot-id")); err == nil {
		s.snapshotID = string(raw)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	_, err = os.Stat(filepath.Join(dir, "partial"))
	s.partial = err == nil
	if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("ack-%d.json", networkEvents))); err == nil {
		s.acknowledged = networkEvents
	}
	listen, err := tls.Listen("tcp", f.Config.Transport.Address, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	t.Logf("independent signed transcript sender ready, head=%d", s.series.head.Cursor)
	for {
		conn, err := listen.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.handle(conn.(*tls.Conn)); err != nil {
			t.Logf("fixture request failed: %v", err)
		}
	}
}

func runRecoveryReader(t *testing.T, dir string) {
	f := readFixture[networkFixture](t, filepath.Join(dir, "fixture.json"))
	cfg := f.Config
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Hour)
	defer cancel()
	db, err := sql.Open("pgx", "user=postgres host=/var/run/postgresql dbname=issuer_reader_fixture sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	exec := func(q string, args ...any) { t.Helper(); _, err := c.ExecContext(ctx, q, args...); must(err) }
	count := func(q string, want int) {
		t.Helper()
		var n int
		must(c.QueryRowContext(ctx, "SELECT count(*) FROM "+q).Scan(&n))
		if n != want {
			t.Fatalf("%s got %d want %d", q, n, want)
		}
	}
	schema := "case_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	exec("CREATE SCHEMA " + schema)
	defer exec("DROP SCHEMA " + schema + " CASCADE")
	exec("SET search_path TO " + schema)
	exec(baseSchema + Schema)
	rows, _ := f.transcript()
	s := cfg.Scope
	exec("INSERT INTO authority_site VALUES(true,2,$1,9,$2)", s.Issuer, f.Keyset)
	exec("INSERT INTO authority_deployment VALUES(true,true,$1,NULL,$2,$3,$4)", s.StreamID, s.OrgID, s.DeploymentID, f.Anchor)
	r, err := cfg.reader()
	must(err)
	w := worker{r, c, cfg}
	must(w.init(ctx))
	must(w.cycle(ctx, false))
	must(w.cycle(ctx, false))
	count("issuer_subject WHERE mapped", 1)
	count("issuer_subject WHERE NOT mapped AND resolve_attempts>0", 32)
	count("issuer_events", 35)
	count("issuer_generation WHERE retired", 1)
	if err := w.cycle(ctx, true); !errors.Is(err, transport.ErrUnavailable) {
		t.Fatalf("partial response should fail closed: %v", err)
	}
	count("issuer_live_scope", 0)
	count("issuer_snapshot", 1)
	count("issuer_pages", 1)
	var op string
	must(c.QueryRowContext(ctx, "SELECT operation_id FROM issuer_snapshot").Scan(&op))
	if err := w.cycle(ctx, false); !errors.Is(err, ErrGap) {
		t.Fatalf("incomplete snapshot bypassed: %v", err)
	}
	w.reader, err = cfg.reader()
	must(err)
	if err := w.cycle(ctx, true); !errors.Is(err, transport.ErrUnavailable) {
		t.Fatalf("committed acknowledgment reply loss should fail closed: %v", err)
	}
	count("issuer_live_scope", 0)
	count("issuer_events", networkEvents)
	count("issuer_snapshot", 0)
	count("issuer_outbox WHERE recorded_ms IS NULL", 1)
	count(fmt.Sprintf("issuer_pages WHERE operation_id='%s'", op), networkPages)
	w.reader, err = cfg.reader()
	must(err)
	must(w.cycle(ctx, false))
	var waitMS int64
	must(c.QueryRowContext(ctx, `SELECT coalesce(greatest(0,ceil(extract(epoch FROM max(resolve_after)-clock_timestamp())*1000))::bigint,0) FROM issuer_subject WHERE NOT mapped`).Scan(&waitMS))
	if waitMS > 30000 {
		t.Fatal("retry exceeds bound")
	}
	time.Sleep(time.Duration(waitMS+1) * time.Millisecond)
	must(w.cycle(ctx, false))
	count("issuer_subject WHERE mapped", 33)
	count("issuer_fence WHERE scope='subject' AND reason='subject_suspended'", networkEvents-35)
	count("issuer_events e JOIN issuer_fence f USING(stream_id,subject,target,scope,reason,revision) WHERE e.scope='subject'", networkEvents-35)
	count("issuer_generation WHERE retired", 1)
	count("issuer_live_scope", 1)
	count("issuer_outbox WHERE recorded_ms IS NULL", 0)
	// Independently verify every stored production envelope using its exact
	// request digest, signature and enrolled public key. The sender's test
	// secret does not exist in this guest.
	pub, err := hex.DecodeString(cfg.Transport.SigningKey)
	must(err)
	var verified int
	func() {
		evidence, err := c.QueryContext(ctx, `SELECT action,request_sha256,response_sha256,envelope,response_signature,signing_sha256,client_sha256 FROM issuer_evidence ORDER BY received_at`)
		must(err)
		defer func() { must(evidence.Close()) }()
		for evidence.Next() {
			var action, request, response, sig, pin, leaf string
			var envelope []byte
			must(evidence.Scan(&action, &request, &response, &envelope, &sig, &pin, &leaf))
			if pin != cfg.Transport.SigningSHA256 || leaf != cfg.Transport.ClientSHA256 || response != transport.SHA256(envelope) || !transport.VerifyDigests(pub, "/private/"+action, leaf, request, response, sig) || transport.Verify(pub, "/private/poll", leaf, envelope, envelope, sig) {
				t.Fatal("invalid retained proof")
			}
			verified++
		}
		must(evidence.Err())
	}()
	if verified < networkPages {
		t.Fatal("missing signed evidence")
	}
	// Selective restore must not trust a present journal and an absent effect.
	// Restore a missing fence and a wrong immutable generation inside rolled
	// back transactions and require the production prefix verifier to refuse.
	series := newRecoverySeries(s, rows, networkPages)
	must(w.close(false))
	for _, corrupt := range []struct {
		page int64
		sql  string
		args []any
	}{
		{4095, "DELETE FROM issuer_fence WHERE target=$1", []any{series.page(op, 4095).Items[31].Target}},
		{1, "UPDATE issuer_generation SET retired=false WHERE correlation=$1", []any{rows[34].Target}},
		{0, "DELETE FROM issuer_subject WHERE subject=$1", []any{unbox(rows[1].Subject)}},
		{0, "UPDATE issuer_subject SET digest=$1 WHERE subject=$2", []any{Zero, unbox(rows[1].Subject)}},
	} {
		tx, err := c.BeginTx(ctx, nil)
		must(err)
		_, err = tx.ExecContext(ctx, corrupt.sql, corrupt.args...)
		must(err)
		page := series.page(op, corrupt.page)
		first, err := appliedPrefix(ctx, tx, s.StreamID, page.Items)
		must(err)
		if first != 32 || !errors.Is(appliedEffects(ctx, tx, s.StreamID, page.Items[:first]), ErrGap) {
			t.Fatal("partial restore admitted")
		}
		must(tx.Rollback())
	}
	must(w.cycle(ctx, false))
	count("issuer_live_scope", 1)
	t.Logf("cross-guest TLS signed recovery complete pages=%d records=%d verified_envelopes=%d delayed_subjects=32 terminal_subjects=%d partial_reply_refused=true durable_ack_reconciled=true partial_restore_refused=true", networkPages, networkEvents, verified, networkEvents-35)
}

func TestRecoveryNetwork(t *testing.T) {
	if *recoveryNetworkRole == "" {
		t.Skip("requires isolated two-guest recovery fixture")
	}
	dir := *recoveryNetworkDir
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		t.Fatal("protected fixture directory required")
	}
	switch *recoveryNetworkRole {
	case "prepare":
		prepareRecoveryNetwork(t, dir)
	case "sender":
		runRecoverySender(t, dir)
	case "reader":
		runRecoveryReader(t, dir)
	default:
		t.Fatal("unknown recovery role")
	}
}
