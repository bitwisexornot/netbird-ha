// native_client_test.go|management/server/workload/native_client_test.go|rev 4.2.0
package workload

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

var nativeSeries = flag.Bool("private-native-series", false, "require a guest lifecycle supervisor on stdin")
var supervisor = bufio.NewReader(os.Stdin)

func control(t *testing.T, phase string) {
	t.Helper()
	if !*nativeSeries {
		return
	}
	_, e := fmt.Fprintln(os.Stdout, "control", phase)
	must(t, e)
	line, err := supervisor.ReadString('\n')
	must(t, err)
	if line != "ok\n" {
		t.Fatal("lifecycle supervisor refused", phase)
	}
}

// Only phase names, public operation commitments and timings leave this test.
type nativeSample struct {
	Phase      string  `json:"phase"`
	Commitment string  `json:"operation_sha256"`
	Result     string  `json:"disposition"`
	TLS        int64   `json:"tls_write_us"`
	Header     int64   `json:"headers_us"`
	Body       int64   `json:"body_us"`
	Verify     int64   `json:"verify_us"`
	Exchange   int64   `json:"exchange_us"`
	Checks     []int64 `json:"check_headers_us"`
	Client     []int64 `json:"client_first_us"`
	Status     int64   `json:"status_us"`
	Total      int64   `json:"total_us"`
}

type timedExchange struct {
	exchange
	mu       sync.Mutex
	decision transport.Timing
	calls    int
	checks   []transport.Timing
}

func (x *timedExchange) PostEvidence(ctx context.Context, path string, wire []byte) ([]byte, transport.Evidence, error) {
	ctx = transport.WithTiming(ctx, func(d transport.Timing) {
		x.mu.Lock()
		defer x.mu.Unlock()
		switch path {
		case issuerPath:
			x.decision = d
			x.calls++
		case checkPath:
			x.checks = append(x.checks, d)
		}
	})
	return x.exchange.PostEvidence(ctx, path, wire)
}

func beginNative(t *testing.T, phase string) *nativeSample {
	_, err := fmt.Fprintf(os.Stdout, "attempt {\"phase\":%q}\n", phase)
	must(t, err)
	return &nativeSample{Phase: phase, Checks: []int64{}, Client: []int64{}}
}

func (n *nativeSample) finish(t *testing.T, x *timedExchange, op, result string) {
	t.Helper()
	x.mu.Lock()
	defer x.mu.Unlock()
	d := x.decision
	n.Commitment = digest([]byte(op))
	n.Result = result
	n.TLS = d.TLSWrite.Microseconds()
	n.Header = d.Header.Microseconds()
	n.Body = d.Body.Microseconds()
	n.Verify = d.Verify.Microseconds()
	n.Exchange = d.Total.Microseconds()
	for _, a := range x.checks {
		n.Checks = append(n.Checks, a.Header.Microseconds())
	}
	buf, err := json.Marshal(n)
	must(t, err)
	_, err = fmt.Fprintln(os.Stdout, "sample", string(buf))
	must(t, err)
	assert(t, id(op) && x.calls == 1 && d.Header > 0 && d.Header < 2*time.Second)
	if result == "unavailable" {
		assert(t, errors.Is(d.Err, transport.ErrUnavailable) && d.HTTPStatus == 503)
	} else {
		assert(t, d.Err == nil && d.HTTPStatus == 200)
	}
	for _, a := range x.checks {
		assert(t, a.Err == nil && a.HTTPStatus == 200 && a.Header > 0 && a.Header < 2*time.Second && a.Total < 2*time.Second)
	}
}

type pairedDevice struct {
	p      ClientProfile
	secret []byte
	dir    string
	owner  *sql.DB
}

func preparePairedDevice(t *testing.T, m material, s *Gateway, base, ip string) *pairedDevice {
	t.Helper()
	g := &s.cfg.Grant
	d := &pairedDevice{dir: filepath.Join(base, "device-"+g.Family), owner: s.db}
	// A production reader runs in another process. Its session retirement
	// and the test's per-phase advisory owner teardown must never discard
	// the duty's warm request backend. Keep a distinct pool per family.
	var database string
	must(t, s.db.QueryRow("SELECT current_database()").Scan(&database))
	suffix, ok := strings.CutPrefix(database, "private_v2_")
	_, decodeErr := hex.DecodeString(suffix)
	assert(t, ok && len(suffix) == 16 && decodeErr == nil)
	requests, err := sql.Open("pgx", "host=/var/run/postgresql user=postgres sslmode=disable dbname="+database+
		" statement_timeout=1600 lock_timeout=400 transaction_timeout=3000")
	must(t, err)
	requests.SetMaxOpenConns(4)
	requests.SetMaxIdleConns(2)
	t.Cleanup(func() { must(t, requests.Close()) })
	s.db = requests
	must(t, os.Mkdir(d.dir, 0700))
	write := func(name string, data []byte) string {
		path := filepath.Join(d.dir, name)
		must(t, newFile(path, data))
		return path
	}
	s.cfg.Source = ip
	s.cfg.Listen = net.JoinHostPort(ip, dec(int64(families[g.Family].Port)))
	d.p = ClientProfile{Version: 2, Binding: m.binding, Address: s.cfg.Listen, Source: ip}
	proof, scope := g.commitments(m.binding)
	issueDeviceTLS(t, m, s, &d.p, write)
	// The enrolled device key and scope are invariant across TLS setup.
	a, b := g.commitments(m.binding)
	assert(t, a == proof && b == scope)
	d.p.Grant = *g
	if g.Family != "machine" {
		recipient, err := ecdh.X25519().NewPrivateKey(random())
		must(t, err)
		d.p.RecipientFile = write("recipient", recipient.Bytes())
		box, verifier, err := seal(m.binding, *g, recipient.PublicKey().Bytes(), s.pepper)
		must(t, err)
		d.p.Delivery = &box
		s.cfg.Verifier = verifier
		d.secret, err = box.open(m.binding, *g, recipient.Bytes())
		must(t, err)
		t.Cleanup(func() { clear(d.secret) })
	}
	rights, err := json.Marshal(g.Rights)
	must(t, err)
	s.cfg.RightsFile = write("rights", rights)
	duty, err := json.Marshal(s.cfg)
	must(t, err)
	dutyFile := write("duty", duty)
	s.packetHash = digest(duty)
	// The peer grants here are confined to the disposable account commissioned
	// by the paired producer. Site installation signatures are tested separately.
	s.current = func() bool {
		b, e := transport.ReadFile(dutyFile, true)
		return e == nil && digest(b) == s.packetHash && s.cfg.rightsApproved() && time.Now().UnixMilli() < min(s.validUntil, g.Expires)
	}
	return d
}

type challengeCapture struct {
	http.ResponseWriter
	capture bytes.Buffer
}

func (c *challengeCapture) Write(b []byte) (int, error) {
	c.capture.Write(b)
	return c.ResponseWriter.Write(b)
}

// Use the production Act entry point including durable journal, real mTLS
// legs, live challenge, key proof, envelope opening, disclosure and readback.
// The recording wrapper never reads bearer headers or changes a response.
func (d *pairedDevice) apply(t *testing.T, ctx context.Context, m material, s *Gateway, phase, action string) {
	t.Helper()
	p := d.p
	p.Journal = filepath.Join(d.dir, phase+".operation")
	file := filepath.Join(d.dir, phase+".json")
	data, err := json.Marshal(p)
	must(t, err)
	must(t, newFile(file, data))
	lease, err := claimOwner(ctx, d.owner, s.binding)
	must(t, err)
	defer lease.release()
	current, original := s.current, s.remote
	s.current = func() bool { return lease.live(ctx) && current() }
	x := &timedExchange{exchange: original}
	s.remote = x
	defer func() { s.current = current; s.remote = original }()
	assert(t, s.current() && s.authorizedToStart(ctx))
	cfg, err := s.tlsConfig()
	must(t, err)
	l, err := net.Listen("tcp4", p.Address)
	must(t, err)
	defer l.Close()
	challenge := make(chan []byte, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == challengePath {
			c := &challengeCapture{ResponseWriter: w}
			s.ServeHTTP(c, r)
			challenge <- c.capture.Bytes()
			return
		}
		s.ServeHTTP(w, r)
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second, WriteTimeout: 6 * time.Second, MaxHeaderBytes: 4096}
	server.SetKeepAlivesEnabled(false)
	done := make(chan error, 1)
	go func() { done <- server.Serve(tls.NewListener(l, cfg)) }()
	defer func() {
		end, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		if server.Shutdown(end) != nil {
			_ = server.Close()
			t.Error("listener did not drain")
		}
		if err := <-done; err != http.ErrServerClosed {
			t.Error("listener stopped early")
		}
	}()
	sample := beginNative(t, phase)
	var mu sync.Mutex
	var written time.Time
	var first []int64
	trace := &httptrace.ClientTrace{
		WroteRequest: func(i httptrace.WroteRequestInfo) {
			mu.Lock()
			defer mu.Unlock()
			if i.Err == nil {
				written = time.Now()
			}
		},
		GotFirstResponseByte: func() {
			mu.Lock()
			defer mu.Unlock()
			if !written.IsZero() {
				first = append(first, time.Since(written).Microseconds())
				written = time.Time{}
			}
		},
	}
	run := httptrace.WithClientTrace(ctx, trace)
	start := time.Now()
	r, err := Act(run, file, action)
	sample.Total = time.Since(start).Microseconds()
	mu.Lock()
	sample.Client = append(sample.Client, first...)
	mu.Unlock()
	if err != nil {
		x.mu.Lock()
		t.Log("native withheld", phase, "total_us", sample.Total, "client_first_us", sample.Client, "decision", x.decision, "checks", x.checks)
		x.mu.Unlock()
		t.Fatal("no native disclosure")
	}
	assert(t, r.Outcome == "committed" && r.Until > time.Now().UnixMilli())
	if action == "pat_access" {
		assert(t, r.Online != nil && !*r.Online)
	}
	start = time.Now()
	status, err := Act(ctx, file, "status")
	sample.Status = time.Since(start).Microseconds()
	must(t, err)
	assert(t, status.Outcome == "committed" && status.Operation == r.Operation && status.Until == 0 && status.Online == nil)
	sample.finish(t, x, r.Operation, "approved")
	assert(t, len(sample.Checks) == 2 && len(sample.Client) == 2)
	for _, duration := range sample.Client {
		assert(t, duration > 0 && duration < 4_000_000)
	}
	// Re-sign the exact spent challenge, without retaining raw client traffic.
	var op Operation
	select {
	case b := <-challenge:
		must(t, json.Unmarshal(b, &op))
	default:
		t.Fatal("challenge not observed")
	}
	assert(t, op.ID == r.Operation)
	proof, err := op.sign(m.binding, p.Grant, m.sign, m.peer)
	must(t, err)
	_, err = s.use(ctx, proof, d.secret)
	assert(t, err != nil)
	x.mu.Lock()
	n := x.calls
	x.mu.Unlock()
	assert(t, n == 1)
}

// Fault probes are deliberately separate from client delivery. An ambiguous
// business operation would correctly fence all later uses of that credential.
func probeNative(t *testing.T, ctx context.Context, s *Gateway, phase string, refresh func()) {
	t.Helper()
	g := s.cfg.Grant
	op, err := s.challenge(ctx, newOperation(g, "pat_access"))
	must(t, err)
	control(t, phase)
	if phase == "pat_expired" {
		// Revocation also removes sponsor eligibility. Observe the real signed
		// withdrawal before checking that the local gateway refuses new work.
		refresh()
		_, err = s.challenge(ctx, newOperation(g, "pat_access"))
		assert(t, errors.Is(err, errDenied))
	}
	sample := beginNative(t, phase)
	x := &timedExchange{exchange: s.remote}
	start := time.Now()
	var req signedRequest
	must(t, s.tx(ctx, func(tx *sql.Tx) error {
		h, _, e := s.guard(ctx, tx, op.Action)
		if phase == "pat_expired" {
			// Only the independent negative probe uses this head. The challenge
			// predates the fault and must still be valid. A fresh inactive
			// disclosure and a current stream distinguish this refusal from
			// a stale feed. No gateway operation or client right is issued.
			if !errors.Is(e, errDenied) {
				return errDenied
			}
			var until time.Time
			e = tx.QueryRowContext(ctx, `SELECT s.cursor,s.digest,least(s.deadline,d.deadline)
				FROM issuer_live_scope s JOIN issuer_sponsors x USING(stream_id)
				JOIN issuer_disclosure d USING(credential)
				WHERE s.stream_id=$1 AND x.credential=$2 AND NOT d.active AND NOT d.terminal
				AND d.head_cursor=s.cursor AND d.head_digest=s.digest
				AND d.deadline>clock_timestamp()`, s.binding.Stream, g.ID).Scan(&h.Cursor, &h.Digest, &until)
			h.Expires = min(until.UnixMilli(), s.validUntil)
		}
		if e != nil {
			return e
		}
		req, e = s.signer.prepare(s.binding, g, op, h, time.Now().UnixMilli())
		return e
	}))
	_, err = req.send(ctx, x, g, op)
	sample.Total = time.Since(start).Microseconds()
	if err != nil {
		sample.finish(t, x, op.ID, "unavailable")
		return
	}
	assert(t, phase == "pat_terminated")
	sample.finish(t, x, op.ID, "approved")
}
