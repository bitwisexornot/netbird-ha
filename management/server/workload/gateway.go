// gateway.go|management/server/workload/gateway.go|rev 4.2.0
package workload

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/net/netutil"
)

type duty struct {
	IssuerGrant   string           `json:"issuerGrantSHA256"`
	RightsFile    string           `json:"rightsFile"`
	Executor      string           `json:"executor"`
	Posture       string           `json:"postureSHA256"`
	Grant         Grant            `json:"grant"`
	Arm           string           `json:"arm"`
	Policy        string           `json:"issuerPolicySHA256"`
	ReviewA       string           `json:"reviewOperationA"`
	ReviewB       string           `json:"reviewOperationB"`
	StepUp        string           `json:"ownerStepUpSHA256"`
	Verifier      string           `json:"verifier"`
	KeyID         string           `json:"keyID"`
	PepperFile    string           `json:"pepperFile"`
	ChallengeFile string           `json:"challengeFile"`
	SignerFile    string           `json:"signerFile"`
	Transport     transport.Config `json:"transport"`
	Listen        string           `json:"listen"`
	Source        string           `json:"source"`
	CertFile      string           `json:"certFile"`
	KeyFile       string           `json:"keyFile"`
	ClientCAFile  string           `json:"clientCAFile"`
	Leaf          string           `json:"leafSHA256"`
	ExecutionDSN  string           `json:"executionDSN"`
	ImportDSN     string           `json:"importDSN"`
}

func peerText(g Grant) string { return base64.StdEncoding.EncodeToString(bytes64(g.PeerKey, 32)) }
func read32(file string) ([]byte, error) {
	b, e := transport.ReadFile(file, true)
	if e != nil || len(b) != 32 || allZero(b) {
		return nil, errDenied
	}
	return b, nil
}
func (d duty) valid(v scope) bool {
	g := d.Grant
	a, err := netip.ParseAddrPort(d.Listen)
	source, se := netip.ParseAddr(d.Source)
	u, originErr := url.Parse(g.Origin)
	address, ae := netip.ParseAddrPort(d.Transport.Address)
	if !opaque(d.Executor) || len(d.Executor) > 63 || !pin(d.Posture) || err != nil || se != nil || originErr != nil || ae != nil || !g.valid(time.Now().UnixMilli()) || g.Family != v.Family ||
		!a.Addr().IsPrivate() || !source.IsPrivate() || !address.Addr().IsPrivate() || a.Addr().Zone() != "" || source.Zone() != "" ||
		u.Port() != dec(int64(a.Port())) || int(address.Port()) != v.Port ||
		v.Grant != d.IssuerGrant || v.Policy != d.Policy || g.Account != v.Account || g.Revision != v.Revision || v.Client != d.Transport.ClientSHA256 || v.Server != d.Transport.ServerSHA256 ||
		v.Response != d.Transport.SigningSHA256 || !id(d.ReviewA) || !id(d.ReviewB) || !pin(d.StepUp) || !pin(d.Leaf) ||
		!unique(d.ReviewA, d.ReviewB, g.Subject, g.ID) || !unique(d.Posture, d.Leaf, g.DeviceLeaf, v.Client, v.Server, v.Signer, v.Response, d.StepUp, d.Policy) ||
		!unique(d.ChallengeFile, d.SignerFile, d.KeyFile, d.Transport.KeyFile, d.ExecutionDSN, d.ImportDSN) {
		return false
	}
	if g.Family == "machine" {
		return d.Verifier == "" && d.KeyID == "" && d.PepperFile == ""
	}
	return id(d.KeyID) && pin(d.Verifier) && d.PepperFile != "" && unique(d.PepperFile, d.ChallengeFile, d.SignerFile, d.KeyFile, d.Transport.KeyFile) && d.Verifier != g.VerifierBinding
}

func (d duty) rightsApproved() bool {
	data, e := transport.ReadFile(d.RightsFile, false)
	return e == nil && digest(data) == rightsDigest(d.Grant)
}
func database(ctx context.Context, file string) (*sql.DB, error) {
	for _, v := range os.Environ() {
		if strings.HasPrefix(v, "PG") {
			return nil, errDenied
		}
	}
	data, e := transport.ReadFile(file, true)
	if e != nil {
		return nil, errDenied
	}
	defer clear(data)
	dsn := strings.TrimSpace(string(data))
	if !strings.HasPrefix(dsn, "postgresql://") {
		return nil, errDenied
	}
	u, e := url.Parse(dsn)
	if e != nil || u.User == nil || u.User.Username() == "" || u.Hostname() == "" || u.Port() == "" || u.Path == "" || u.Query().Get("sslmode") != "verify-full" || u.Query().Get("sslrootcert") == "" {
		return nil, errDenied
	}
	for k, v := range u.Query() {
		switch k {
		case "sslmode", "sslrootcert", "sslcert", "sslkey", "passfile":
		default:
			return nil, errDenied
		}
		if len(v) != 1 {
			return nil, errDenied
		}
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil || cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName == "" || len(cfg.Fallbacks) > 0 {
		return nil, errDenied
	}
	cfg.ConnectTimeout = 2 * time.Second
	cfg.TLSConfig.MinVersion = tls.VersionTLS13
	cfg.RuntimeParams = map[string]string{"search_path": "pg_catalog", "statement_timeout": "1600", "lock_timeout": "400", "transaction_timeout": "3000"}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	var ok bool
	if db.QueryRowContext(ctx, `SELECT NOT pg_is_in_recovery() AND current_user=session_user
  AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
  FROM pg_roles WHERE rolname=current_user`).Scan(&ok) != nil || !ok {
		db.Close()
		return nil, errDenied
	}
	return db, nil
}

func open(ctx context.Context, path, f string, importing bool) (*Gateway, error) {
	p, e := deployment.Load(path)
	if e != nil || p.CredentialFile == "" || (!importing && !p.Placed()) {
		return nil, errDenied
	}
	var approvals approvalSnapshot
	doc, ref, e := approvals.load(p, f)
	if e != nil {
		return nil, errDenied
	}
	a := doc.Activation
	v := a.Scopes[f]
	var d duty
	body, e := transport.ReadFile(ref.File, true)
	if e != nil || digest(body) != ref.Digest || transport.Decode(body, &d) != nil || d.Arm != ref.Arm || !ref.matches(d.Grant) || !d.valid(v) || !d.rightsApproved() {
		return nil, errDenied
	}
	s := &Gateway{binding: Binding{p.DeploymentID, p.OrganizationID, p.Issuer, p.CLIStream, a.Epoch},
		cfg: d, packetHash: ref.Digest, profileHash: p.Digest, validUntil: a.ValidUntil * 1000}
	if !s.binding.valid() {
		return nil, errDenied
	}
	if importing {
		s.db, e = database(ctx, d.ImportDSN)
		if e != nil {
			return nil, errDenied
		}
		return s, nil
	}
	seed, e := read32(d.SignerFile)
	if e != nil {
		return nil, errDenied
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	if digest(key.Public().(ed25519.PublicKey)) != v.Signer {
		return nil, errDenied
	}
	s.signer = signer{key, v.Client, v.ProofSeconds * 1000, v.DecisionSeconds * 1000}
	s.challengeKey, e = read32(d.ChallengeFile)
	if e != nil || digest(seed) == digest(s.challengeKey) {
		return nil, errDenied
	}
	if f != "machine" {
		s.pepper, e = read32(d.PepperFile)
		if e != nil || !unique(digest(s.pepper), digest(seed), digest(s.challengeKey)) {
			return nil, errDenied
		}
	}
	s.remote, e = transport.New(d.Transport)
	if e != nil {
		return nil, errDenied
	}
	s.db, e = database(ctx, d.ExecutionDSN)
	if e != nil {
		return nil, errDenied
	}
	var matches bool
	if s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM credential_v2.grants g WHERE
   g.credential=$1 AND g.envelope=$2 AND g.executor=session_user AND g.valid_until>clock_timestamp() AND NOT EXISTS
   (SELECT FROM credential_v2.retired r WHERE r.credential=g.credential))
   AND NOT has_table_privilege(current_user,'credential_v2.grants','INSERT, UPDATE, DELETE')`, d.Grant.ID, s.packetHash).Scan(&matches) != nil || !matches {
		s.db.Close()
		return nil, errDenied
	}
	s.current = approvals.current(path, p, d, ref)
	return s, nil
}

// current binds the exact profile, allocation and optional resource bytes
// verified by deployment.Load. Replacements require a new verified startup.
func (a approvalSnapshot) current(path string, p deployment.Profile, d duty, ref reference) func() bool {
	a.files = append(a.files[:len(a.files):len(a.files)], approvalFile{path, p.Digest})
	if p.PlacementFile != "" {
		a.files = append(a.files, approvalFile{p.PlacementFile, p.PlacementSHA256})
	}
	if p.ResourceFile != "" {
		a.files = append(a.files, approvalFile{p.ResourceFile, p.ResourceSHA256})
	}
	return func() bool {
		if !a.active(d.Grant, time.Now().UnixMilli()) || !a.sameFiles() {
			return false
		}
		b, err := transport.ReadFile(ref.File, true)
		defer clear(b)
		return err == nil && digest(b) == ref.Digest && d.rightsApproved() && p.Placed() &&
			a.active(d.Grant, time.Now().UnixMilli())
	}
}

func (s *Gateway) tlsConfig() (*tls.Config, error) {
	d := s.cfg
	cert, err := transport.ReadFile(d.CertFile, false)
	if err != nil {
		return nil, errDenied
	}
	key, err := transport.ReadFile(d.KeyFile, true)
	if err != nil {
		return nil, errDenied
	}
	defer clear(key)
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil || digest(pair.Certificate[0]) != d.Leaf {
		return nil, errDenied
	}
	u, _ := url.Parse(d.Grant.Origin)
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || leaf.VerifyHostname(u.Hostname()) != nil || time.Now().Before(leaf.NotBefore) || time.Until(leaf.NotAfter) < time.Second*5 {
		return nil, errDenied
	}
	ca, e := transport.ReadFile(d.ClientCAFile, false)
	pool := x509.NewCertPool()
	if e != nil || !pool.AppendCertsFromPEM(ca) {
		return nil, errDenied
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"},
		Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, VerifyConnection: func(c tls.ConnectionState) error {
			if len(c.VerifiedChains) == 0 || c.ServerName != u.Hostname() || time.Until(leaf.NotAfter) < 5*time.Second {
				return errDenied
			}
			device := c.PeerCertificates[0]
			k, ok := device.PublicKey.(ed25519.PublicKey)
			if !ok || time.Until(device.NotAfter) < 5*time.Second || digest(device.Raw) != d.Grant.DeviceLeaf || !k.Equal(d.Grant.device()) {
				return errDenied
			}
			return nil
		}}, nil
}

type challengeRequest struct {
	ID         string `json:"operation"`
	Action     string `json:"action"`
	Credential string `json:"credential"`
	Revision   int64  `json:"revision"`
}

func (s *Gateway) handle(r *http.Request) (any, error) {
	g := s.cfg.Grant
	ctx := r.Context()
	ip, e := netip.ParseAddrPort(r.RemoteAddr)
	if e != nil || ip.Addr().String() != s.cfg.Source || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
		r.Proto != "HTTP/1.1" || "https://"+r.Host != g.Origin || r.URL.RawQuery != "" || r.RequestURI != r.URL.Path ||
		len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.ContentLength < 0 || r.ContentLength > 4096 ||
		!s.limit(ctx, ip.Addr().String()) || !s.current() {
		return nil, errDenied
	}
	for k, v := range r.Header {
		switch k {
		case "Authorization", "X-Device-Proof", "User-Agent", "Accept", "Content-Type", "Content-Length", "Connection":
		default:
			return nil, errDenied
		}
		if len(v) != 1 {
			return nil, errDenied
		}
	}
	buf, e := io.ReadAll(io.LimitReader(r.Body, 4097))
	defer clear(buf)
	if e != nil || int64(len(buf)) != r.ContentLength {
		return nil, errDenied
	}
	path := r.URL.Path
	if path == challengePath || path == statusPath {
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Device-Proof") != "" {
			return nil, errDenied
		}
		var a challengeRequest
		if transport.Decode(buf, &a) != nil || a.Credential != g.ID || a.Revision != g.Revision {
			return nil, errDenied
		}
		if path == statusPath {
			result, e := s.status(ctx, a.ID)
			if e != nil || a.Action != result.Action {
				return nil, errDenied
			}
			return result, nil
		}
		return s.challenge(ctx, Operation{ID: a.ID, Credential: a.Credential, Revision: a.Revision, Action: a.Action})
	}
	if r.Method != g.Method || path != g.Path {
		return nil, errDenied
	}
	var secret []byte
	switch g.Family {
	case "pat", "setup":
		scheme := "NetBranch-PAT "
		if g.Family == "setup" {
			scheme = "NetBranch-Setup "
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), scheme)
		if !ok {
			return nil, errDenied
		}
		secret = bytes64(token, 32)
		defer clear(secret)
	case "machine":
		if r.Header.Get("Authorization") != "" {
			return nil, errDenied
		}
	default:
		return nil, errDenied
	}
	if g.Family == "pat" {
		if len(buf) != 0 || r.Header.Get("Content-Type") != "" {
			return nil, errDenied
		}
		buf, e = raw.DecodeString(r.Header.Get("X-Device-Proof"))
		if e != nil || raw.EncodeToString(buf) != r.Header.Get("X-Device-Proof") {
			return nil, errDenied
		}
	} else if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Device-Proof") != "" {
		return nil, errDenied
	}
	var p Proof
	if transport.Decode(buf, &p) != nil {
		return nil, errDenied
	}
	return s.use(ctx, p, secret)
}

// disclosure binds the one permitted read to its committed operation. The
// scope and account locks cover the final short, deadline-bounded flush.
// Neither a retry nor a lookup is a second chance to retrieve protected data.
func (s *Gateway) disclosure(ctx context.Context, w http.ResponseWriter, r Result) error {
	until, err := s.beforeWrite(ctx, r)
	// beforeWrite validates the owner on return. deliver checks it once
	// more under the scope and account locks before releasing any bytes.
	if err != nil {
		return errDenied
	}
	data, e := json.Marshal(r)
	if e != nil {
		return errDenied
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		head, online, e := s.guard(ctx, tx, r.Action)
		if e != nil || (r.Action == "pat_access" && (r.Online == nil || *r.Online != online)) || head.Expires < r.Until {
			return errDenied
		}
		return deliver(ctx, w, data, min(until, r.Until), s.current)
	})
}

// Never retry or append an error to a partially written protected result.
// After a transport failure the original operation remains authoritative.
func deliver(ctx context.Context, w http.ResponseWriter, data []byte, until int64, current func() bool) error {
	limit := min(until, time.Now().UnixMilli()+250)
	if end, ok := ctx.Deadline(); ok {
		limit = min(limit, end.UnixMilli())
	}
	ctl := http.NewResponseController(w)
	active := func() bool { return ctx.Err() == nil && time.Now().UnixMilli() < limit }
	if !active() || !current() || ctl.SetWriteDeadline(time.UnixMilli(limit)) != nil || !active() {
		return errDenied
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", dec(int64(len(data))))
	if n, err := w.Write(data); n != len(data) || err != nil || !active() || ctl.Flush() != nil || !active() {
		return errDenied
	}
	return nil
}

func (s *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "close")
	r.Close = true
	answer, err := s.handle(r)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if result, ok := answer.(Result); ok && result.Until != 0 {
		err = s.disclosure(r.Context(), w, result)
		if err != nil {
			if w.Header().Get("Content-Length") != "" {
				panic(http.ErrAbortHandler)
			}
			w.WriteHeader(http.StatusForbidden)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}

// Run starts exactly one family. A disabled profile creates no listener.
func Run(ctx context.Context, path, family string, commission bool) error {
	s, e := open(ctx, path, family, commission)
	if e != nil {
		return errDenied
	}
	defer s.db.Close()
	if commission {
		return s.Import(ctx)
	}
	defer clear(s.challengeKey)
	defer clear(s.pepper)
	defer clear(s.signer.Key)
	// Preserve four independent request slots alongside the owner session.
	s.db.SetMaxOpenConns(5)
	lease, e := claimOwner(ctx, s.db, s.binding)
	if e != nil {
		return errDenied
	}
	defer lease.release()
	current := s.current
	s.current = func() bool {
		// Probe first so a blocked session cannot age a successful time or
		// placement check while it waits for the database.
		return lease.live(ctx) && current()
	}
	if !s.current() || !s.authorizedToStart(ctx) {
		return errDenied
	}
	config, e := s.tlsConfig()
	if e != nil {
		return errDenied
	}
	server := &http.Server{Handler: s, TLSConfig: config, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second,
		WriteTimeout: 6 * time.Second, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	server.SetKeepAlivesEnabled(false)
	l, e := net.Listen("tcp", s.cfg.Listen)
	if e != nil {
		return errDenied
	}
	defer l.Close()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	done := make(chan error, 1)
	go func() { done <- server.Serve(tls.NewListener(netutil.LimitListener(l, 4), config)) }()
	for {
		select {
		case <-ctx.Done():
		case <-tick.C:
			if s.current() {
				continue
			}
		case <-done:
			_ = server.Close()
			return errDenied
		}
		closing, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		err := server.Shutdown(closing)
		cancel()
		if err != nil {
			_ = server.Close()
			return errDenied
		}
		if <-done == http.ErrServerClosed && ctx.Err() != nil {
			return nil
		}
		return errDenied
	}
}
