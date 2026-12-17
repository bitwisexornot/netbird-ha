// gateway.go|proxy/internal/resource/gateway.go|rev 4.0.0

// Package resource handles private HTTP requests on a verified tunnel listener.
// It intentionally bypasses the general reverse proxy transport, which can
// rewrite paths, retry requests and select a different backend after admission.
package resource

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
	jwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
	pb "github.com/bitwisexornot/netbranch/shared/management/proto"
	"google.golang.org/grpc"
)

type management interface {
	AuthorizeResource(context.Context, *pb.ResourceIntent, ...grpc.CallOption) (*pb.ResourceProof, error)
}
type Vendor struct {
	Identity jwt.Profile      `json:"identity"`
	EpochDB  EpochDatabase    `json:"epochDatabase"`
	Floor    int64            `json:"minimumEpoch"`
	Keyset   string           `json:"minimumKeyset"`
	Decision transport.Config `json:"decision"`
}
type Target struct {
	Policy             resourcegate.Policy `json:"policy"`
	BackendCA          string              `json:"backendCA"`
	BackendCertificate string              `json:"backendCertificate"`
	BackendKey         string              `json:"backendKey"`
	BackendClientLeaf  string              `json:"backendClientSHA256"`
	Vendor             *Vendor             `json:"vendor,omitempty"`
}

const ProfilePath = "/etc/netbranch/proxy-resource.json"

type Profile struct {
	Management     string   `json:"management"`
	ManagementCA   string   `json:"managementCA"`
	ManagementLeaf string   `json:"managementLeafSHA256"`
	Version        int      `json:"version"`
	Targets        []Target `json:"targets"`
}
type gatewayTarget struct {
	policy        resourcegate.Policy
	tls           *tls.Config
	clientIssuers []*x509.Certificate
	validator     *jwt.Verifier
	decisions     *transport.Client
}
type Gateway struct {
	rpc     management
	targets map[string]*gatewayTarget
}
type floor struct {
	next   jwt.EpochStore
	min    int64
	digest string
}

func (f floor) AcceptEpoch(ctx context.Context, issuer string, epoch int64, digest string) error {
	if epoch < f.min || epoch == f.min && digest != f.digest {
		return resourcegate.ErrDenied
	}
	return f.next.AcceptEpoch(ctx, issuer, epoch, digest)
}
func profile(path string) (Profile, error) {
	raw, err := deployment.Read(path)
	var cfg Profile
	if err != nil || transport.Decode(raw, &cfg) != nil || cfg.Version != 3 || len(cfg.Targets) < 1 || len(cfg.Targets) > 256 || !deployment.ValidHash(cfg.ManagementLeaf) {
		return Profile{}, resourcegate.ErrDenied
	}
	policies := make([]resourcegate.Policy, len(cfg.Targets))
	private := map[string]bool{}
	for n, t := range cfg.Targets {
		policies[n] = t.Policy
		if t.Policy.Integrated() != (t.Vendor != nil) {
			return Profile{}, resourcegate.ErrDenied
		}
		paths := []string{t.BackendKey, t.BackendClientLeaf}
		if t.Vendor != nil {
			paths = append(paths, t.Vendor.EpochDB.TLS.KeyFile, t.Vendor.EpochDB.TLS.ClientSHA256, t.Vendor.EpochDB.User, t.Vendor.Decision.ClientSHA256, t.Vendor.Decision.KeyFile)
		}
		for _, path := range paths {
			if path == "" || private[path] {
				return Profile{}, resourcegate.ErrDenied
			}
			private[path] = true
		}
	}
	if !resourcegate.ValidSet(policies) {
		return Profile{}, resourcegate.ErrDenied
	}
	return cfg, nil
}

// Bootstrap reads identity before any Management connection or token use.
func Bootstrap(path string) (string, string, string, *tls.Config, error) {
	cfg, e := profile(path)
	u, err := url.Parse(cfg.Management)
	if e != nil || err != nil || u.User != nil || u.Scheme != "https" || u.Hostname() == "" || "https://"+u.Host != cfg.Management {
		return "", "", "", nil, resourcegate.ErrDenied
	}
	ca, e := deployment.Read(cfg.ManagementCA)
	roots := x509.NewCertPool()
	if e != nil || !roots.AppendCertsFromPEM(ca) {
		return "", "", "", nil, resourcegate.ErrDenied
	}
	id, cluster := cfg.Targets[0].Policy.Proxy, cfg.Targets[0].Policy.Cluster
	for _, target := range cfg.Targets {
		if target.Policy.Validate() != nil || target.Policy.Cluster != cluster || target.Policy.Proxy != id || target.Policy.Leaf == cfg.ManagementLeaf || target.BackendCA == cfg.ManagementCA {
			return "", "", "", nil, resourcegate.ErrDenied
		}
	}
	pin := cfg.ManagementLeaf
	c := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: u.Hostname(), RootCAs: roots, SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || s.DidResume || deployment.SHA(s.PeerCertificates[0].Raw) != pin {
				return resourcegate.ErrDenied
			}
			return nil
		}}
	return id, cluster, cfg.Management, c, nil
}

func Load(path, proxyID, cluster string, m management) (*Gateway, error) {
	if m == nil {
		return nil, resourcegate.ErrDenied
	}
	return prepare(path, proxyID, cluster, m)
}

// Record public-key identities across authorities, destinations and services.
// Checking filenames and DER leaf pins alone misses a reissued shared key.
type keyInventory map[string]bool

func (keys keyInventory) reserve(pin string) bool {
	if !deployment.ValidHash(pin) || keys[pin] {
		return false
	}
	keys[pin] = true
	return true
}

func (keys keyInventory) enroll(target *gatewayTarget) bool {
	client := target.tls.Certificates[0].Leaf
	if !keys.reserve(deployment.SHA(client.RawSubjectPublicKeyInfo)) ||
		target.decisions != nil && !keys.reserve(target.decisions.ClientSPKIDigest()) {
		return false
	}
	p := target.policy
	for _, encoded := range []string{p.ManagementKey, p.DecisionKey, p.ReceiptKey} {
		if encoded == "" {
			continue
		}
		raw, err := hex.DecodeString(encoded)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return false
		}
		der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(raw))
		if err != nil || !keys.reserve(deployment.SHA(der)) {
			return false
		}
	}
	return true
}

func prepare(path, proxyID, cluster string, m management) (*Gateway, error) {
	cfg, err := profile(path)
	if err != nil {
		return nil, resourcegate.ErrDenied
	}
	g := &Gateway{rpc: m, targets: make(map[string]*gatewayTarget)}
	keys := keyInventory{}
	for _, t := range cfg.Targets {
		p := t.Policy
		if p.Validate() != nil || p.Proxy != proxyID || p.Cluster != cluster || p.Integrated() != (t.Vendor != nil) || g.targets[p.Service] != nil {
			return nil, resourcegate.ErrDenied
		}
		ca, err := deployment.Read(t.BackendCA)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(ca) {
			return nil, resourcegate.ErrDenied
		}
		cert, err := deployment.Read(t.BackendCertificate)
		if err != nil {
			return nil, resourcegate.ErrDenied
		}
		key, err := deployment.ReadSecret(t.BackendKey)
		if err != nil {
			return nil, resourcegate.ErrDenied
		}
		pair, err := tls.X509KeyPair(cert, key)
		clear(key)
		if err != nil || pair.Leaf == nil || pair.Leaf.IsCA || deployment.SHA(pair.Leaf.Raw) != t.BackendClientLeaf || t.BackendClientLeaf == p.Leaf {
			return nil, resourcegate.ErrDenied
		}
		gate := &gatewayTarget{policy: p, tls: &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: p.SAN, RootCAs: roots, SessionTicketsDisabled: true,
			NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{pair},
		}}
		for _, raw := range pair.Certificate[1:] {
			issuer, err := x509.ParseCertificate(raw)
			if err != nil || !issuer.IsCA {
				return nil, resourcegate.ErrDenied
			}
			gate.clientIssuers = append(gate.clientIssuers, issuer)
		}
		if v := t.Vendor; v != nil {
			if p.DecisionKey != v.Decision.SigningKey || p.ClientLeaf != v.Decision.ClientSHA256 || v.Identity.Issuer != p.Issuer || v.Identity.ClientOrigin == p.Origin || v.Identity.DashboardOrigin == p.Origin ||
				v.Decision.SigningSHA256 == deployment.SHA(p.PublicKey()) || v.Floor < 1 || !deployment.ValidHash(v.Keyset) ||
				t.BackendClientLeaf == p.ClientLeaf || v.Decision.CAFile == t.BackendCA || v.Decision.CAFile == v.Identity.CAFile {
				return nil, resourcegate.ErrDenied
			}
			gate.decisions, err = transport.New(v.Decision)
			if err != nil {
				return nil, resourcegate.ErrDenied
			}
			epochs, e := connectEpochs(v.EpochDB, p, v.Identity.Tenant)
			if e != nil || !keys.reserve(epochs.channel.ClientSPKIDigest()) {
				return nil, resourcegate.ErrDenied
			}
			gate.validator, err = jwt.NewVerifier(v.Identity, floor{epochs, v.Floor, v.Keyset})
			if err != nil {
				return nil, resourcegate.ErrDenied
			}
		} else if p.ClientLeaf != t.BackendClientLeaf {
			return nil, resourcegate.ErrDenied
		}
		if !keys.enroll(gate) {
			return nil, resourcegate.ErrDenied
		}
		g.targets[p.Service] = gate
	}
	return g, nil
}

// Submitted metadata is never used to choose identity, listener or target.
// Only the configured application credential can go to an upstream.
func readRequest(r *http.Request, p resourcegate.Policy) ([]byte, string, bool) {
	if r.TLS == nil || r.TLS.ServerName != p.Domain() || r.TLS.Version < tls.VersionTLS13 || r.Host != p.Authority() ||
		r.URL == nil || r.URL.IsAbs() || r.URL.User != nil || r.URL.Host != "" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.URL.Fragment != "" || r.RequestURI != r.URL.Path || !p.Allows(r.Method, r.URL.Path) || r.ContentLength < 0 || r.ContentLength > 32768 ||
		len(r.TransferEncoding) > 0 || len(r.Trailer) > 0 || r.Header.Get("Origin") != "" && r.Header.Get("Origin") != p.Origin {
		return nil, "", false
	}
	for k, v := range r.Header {
		name := strings.ToLower(k)
		if len(v) != 1 || strings.HasPrefix(name, "x-netbranch-") || strings.HasPrefix(name, "x-forwarded-") || strings.HasPrefix(name, "x-auth-") || strings.HasPrefix(name, "x-remote-") {
			return nil, "", false
		}
		switch name {
		case "forwarded", "proxy-authorization", "x-real-ip", "cookie", "upgrade", "trailer", "content-encoding", "transfer-encoding", "expect", "te", "x-original-url", "x-rewrite-url", "x-http-method-override":
			return nil, "", false
		case "connection":
			if !strings.EqualFold(v[0], "close") {
				return nil, "", false
			}
		}
	}
	id := r.Header.Get("X-Request-ID")
	if !deployment.ID(id) || ((r.Method == "GET" || r.Method == "HEAD") && r.ContentLength > 0) {
		return nil, "", false
	}
	if p.Integrated() && r.ContentLength != 0 && r.Header.Get("Content-Type") != "application/json" {
		return nil, "", false
	}
	if !p.Integrated() && len(r.Header.Values("Authorization")) != 0 {
		return nil, "", false
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 32769))
	if e != nil || int64(len(b)) != r.ContentLength {
		clear(b)
		return nil, "", false
	}
	return b, id, true
}

// Check the verified path through the request window. A certificate may
// still be valid at handshake time but expire before a response is released.
func chainCovers(chain []*x509.Certificate, now, end time.Time) bool {
	for _, cert := range chain {
		if cert == nil || now.Before(cert.NotBefore) || !end.Before(cert.NotAfter) {
			return false
		}
	}
	return len(chain) > 0
}

func (t *gatewayTarget) check(conn *tls.Conn) bool {
	state := conn.ConnectionState()
	now := time.Now()
	end := now.Add(5 * time.Second)
	client := t.tls.Certificates[0].Leaf
	if client == nil || now.Before(client.NotBefore) || !end.Before(client.NotAfter) ||
		(len(t.clientIssuers) > 0 && !chainCovers(t.clientIssuers, now, end)) ||
		!state.HandshakeComplete || state.DidResume || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 ||
		state.Version != tls.VersionTLS13 || (state.NegotiatedProtocol != "" && state.NegotiatedProtocol != "http/1.1") {
		return false
	}
	leaf := state.PeerCertificates[0]
	if deployment.SHA(leaf.Raw) != t.policy.Leaf || bytes.Equal(leaf.RawSubjectPublicKeyInfo, client.RawSubjectPublicKeyInfo) {
		return false
	}
	for _, san := range leaf.DNSNames {
		if san == t.policy.SAN {
			for _, chain := range state.VerifiedChains {
				if chainCovers(chain, now, end) {
					return true
				}
			}
			return false
		}
	}
	return false
}

func (t *gatewayTarget) dial(ctx context.Context) (*tls.Conn, error) {
	if t.tls == nil || len(t.tls.Certificates) != 1 {
		return nil, resourcegate.ErrDenied
	}
	// The TLS client otherwise accepts a server that never requests its
	// certificate. Keep selection local to this one complete handshake.
	cfg := t.tls.Clone()
	identity := &t.tls.Certificates[0]
	cfg.Certificates = nil
	presented := false
	cfg.GetClientCertificate = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if err := req.SupportsCertificate(identity); err != nil {
			return nil, resourcegate.ErrDenied
		}
		presented = true
		return identity, nil
	}
	dial := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: 1500 * time.Millisecond}}
	c, err := dial.DialContext(ctx, "tcp4", t.policy.Address())
	if err != nil {
		return nil, resourcegate.ErrDenied
	}
	conn, ok := c.(*tls.Conn)
	if !ok || !presented || !t.check(conn) {
		_ = c.Close()
		return nil, resourcegate.ErrDenied
	}
	return conn, nil
}

// Serve is called only on the authenticated account listener. current checks
// the live local roster again immediately before the first application byte.
func (g *Gateway) Serve(w http.ResponseWriter, r *http.Request, account, service string, ip netip.Addr, key string, current func() bool) (bool, int) {
	t := g.targets[service]
	if t == nil || t.policy.Account != account || !current() {
		return false, 404
	}
	p := t.policy
	until := time.UnixMilli(min(time.Now().Add(5*time.Second).UnixMilli(), p.Until))
	ctx, cancel := context.WithDeadline(r.Context(), until)
	defer cancel()
	rc := http.NewResponseController(w)
	if r.ContentLength > 0 {
		if rc.SetReadDeadline(until) != nil {
			return false, 503
		}
		defer resetDeadline(rc.SetReadDeadline)
	}
	b, id, ok := readRequest(r, p)
	if !ok {
		return false, 400
	}
	defer clear(b)
	hash, err := resourcegate.PeerHash(key)
	if err != nil {
		return false, 403
	}
	i := &pb.ResourceIntent{PolicySha256: p.Digest(), OperationId: id, ProxyId: p.Proxy, Cluster: p.Cluster, AccountId: account, ServiceId: service,
		TunnelIp: ip.String(), PeerSha256: hash, Origin: p.Origin, Method: r.Method, Path: r.URL.Path, BodyBytes: int32(len(b)),
		BodySha256: deployment.SHA(b), BackendLeafSha256: p.Leaf, ClientLeafSha256: p.ClientLeaf, ResourceId: p.Resource,
		PolicyRevision: p.Revision, Phase: pb.ResourceIntent_RESERVE}
	var token string
	if p.Integrated() {
		compact, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(compact) == 0 || strings.Contains(r.Header.Get("X-Application-Authorization"), compact) {
			return false, 401
		}
		u, e := t.validator.VerifyResource(ctx, compact, p.Audience)
		if e != nil {
			return false, 403
		}
		token = compact
		i.Subject = u.Subject
		i.CompactSha256 = deployment.SHA([]byte(token))
		if until.After(u.ExpiresAt) {
			until = u.ExpiresAt
			var stop context.CancelFunc
			ctx, stop = context.WithDeadline(ctx, until)
			defer stop()
		}
	}
	if !p.Matches(i) {
		return false, 403
	}
	proof, e := g.rpc.AuthorizeResource(ctx, i)
	if e != nil || !p.Verify(i, proof, time.Now().UnixMilli()) {
		return false, 403
	}
	cutoff := min(until.UnixMilli(), proof.ExpiresMs)
	ctx, cancelReservation := context.WithDeadline(ctx, time.UnixMilli(cutoff-75))
	defer cancelReservation()
	i.ProofSha256 = proof.ProofSha256
	if p.Integrated() {
		d, e := p.Decide(ctx, t.decisions, i, proof, token)
		if e != nil {
			return false, 403
		}
		cutoff = min(cutoff, d.Expires)
		i.DecisionSha256 = d.Evidence
	}
	deadline := time.UnixMilli(cutoff - 75)
	if !current() || ctx.Err() != nil || !time.Now().Before(deadline) {
		return false, 403
	}
	ctx, cancelDispatch := context.WithDeadline(ctx, deadline)
	defer cancelDispatch()
	// Neither a TLS handshake nor a TCP connection may reach the backend
	// until both Management and the external resource owner have approved.
	conn, e := t.dial(ctx)
	if e != nil {
		return false, 503
	}
	defer conn.Close()
	closeConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer closeConn()
	if !current() || ctx.Err() != nil || !t.check(conn) || !time.Now().Before(deadline) {
		return false, 403
	}
	i.Phase = pb.ResourceIntent_DISPATCH
	allowed, e := g.rpc.AuthorizeResource(ctx, i)
	if e != nil || allowed == nil || allowed.OperationId != id || allowed.ProofSha256 != proof.ProofSha256 {
		return false, 403
	}
	deadline = time.UnixMilli(min(cutoff, allowed.ExpiresMs) - 75)
	if !current() || !t.check(conn) || ctx.Err() != nil || !time.Now().Before(deadline) || conn.SetDeadline(deadline) != nil {
		return false, 503
	}
	if rc.SetWriteDeadline(deadline) != nil {
		return false, 503
	}
	defer resetDeadline(rc.SetWriteDeadline)
	status, content, media, e := forward(conn, r, b, p, i, deadline)
	if e != nil || !time.Now().Before(deadline) || ctx.Err() != nil || !t.check(conn) {
		clear(content)
		return false, 502
	}
	defer clear(content)
	i.Phase = pb.ResourceIntent_OBSERVED
	i.ObservedStatus = int32(status)
	ctx, cancelDelivery := context.WithDeadline(ctx, deadline)
	defer cancelDelivery()
	observed, e := g.rpc.AuthorizeResource(ctx, i)
	if e != nil || observed == nil || observed.OperationId != id || observed.ProofSha256 != i.ProofSha256 {
		return false, 502
	}
	deadline = time.UnixMilli(min(deadline.UnixMilli(), observed.ExpiresMs-75))
	if !current() || ctx.Err() != nil || !time.Now().Before(deadline) || rc.SetWriteDeadline(deadline) != nil {
		return false, 502
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", media)
	w.WriteHeader(status)
	release(ctx, w, rc, content, current, deadline)
	return true, 0
}

// release bounds data queued between roster reads. Once headers have been
// accepted an uncertain delivery must abort the stream, never send a new status.
func release(ctx context.Context, w http.ResponseWriter, rc *http.ResponseController, content []byte, current func() bool, deadline time.Time) {
	for {
		part := content[:min(len(content), 64<<10)]
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			panic(http.ErrAbortHandler)
		}
		if n, err := w.Write(part); err != nil || n != len(part) || rc.Flush() != nil ||
			ctx.Err() != nil || !time.Now().Before(deadline) {
			panic(http.ErrAbortHandler)
		}
		content = content[len(part):]
		if len(content) == 0 {
			return
		}
		if !current() {
			panic(http.ErrAbortHandler)
		}
	}
}

// An unsupported reset must terminate the transport, including a connection
// that would otherwise be reused by another request.
func resetDeadline(set func(time.Time) error) {
	if err := set(time.Time{}); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func forward(conn *tls.Conn, in *http.Request, body []byte, p resourcegate.Policy, intent *pb.ResourceIntent, deadline time.Time) (int, []byte, string, error) {
	// Write exactly once to the already authenticated channel. No HTTP transport,
	// implicit proxy, cookie jar, automatic redial or redirect handling.
	req := &http.Request{Method: in.Method, URL: &url.URL{Path: in.URL.Path}, Host: p.SAN, Header: make(http.Header), ContentLength: int64(len(body)), Close: true}
	if len(body) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	for _, key := range []string{"Content-Type", "Accept", "X-Application-Authorization"} {
		if v := in.Header.Get(key); v != "" {
			req.Header.Set(key, v)
		}
	}
	// Never copy a caller-supplied internal header. Supply exactly the ID
	// reserved by Management and bound to this request and destination.
	operationID := intent.OperationId
	if !deployment.ID(operationID) {
		return 0, nil, "", resourcegate.ErrDenied
	}
	req.Header.Set("X-NetBranch-Operation-ID", operationID)
	if resourcegate.Mutating(in.Method) {
		if !deployment.ValidHash(p.ReceiptKey) {
			return 0, nil, "", resourcegate.ErrDenied
		}
		req.Header.Set("X-NetBranch-Backend-Operation", resourcegate.BackendOperation(p.Deployment, p.Resource, operationID))
		req.Header.Set("X-NetBranch-Intent", resourcegate.IntentCommitment(intent))
		req.Header.Set("X-NetBranch-Expires-Ms", strconv.FormatInt(deadline.UnixMilli(), 10))
	}
	if req.Write(conn) != nil {
		return 0, nil, "", resourcegate.ErrDenied
	}
	return readResponse(conn, req, p, intent)
}

func readResponse(conn io.Reader, req *http.Request, p resourcegate.Policy, intent *pb.ResourceIntent) (int, []byte, string, error) {
	const limit = 1 << 20
	res, e := response(conn, req)
	if e != nil {
		return 0, nil, "", resourcegate.ErrDenied
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 && res.StatusCode < 400 || res.StatusCode > 599 ||
		res.ContentLength > limit || len(res.Trailer) > 0 ||
		(res.ContentLength < 0 && (len(res.TransferEncoding) != 1 || res.TransferEncoding[0] != "chunked")) ||
		(len(res.TransferEncoding) > 0 && (res.ContentLength >= 0 || res.StatusCode == 204)) {
		return 0, nil, "", resourcegate.ErrDenied
	}
	receipts := res.Header.Values("X-NetBranch-Receipt")
	if resourcegate.Mutating(req.Method) {
		if len(receipts) != 1 {
			return 0, nil, "", resourcegate.ErrDenied
		}
		receipt, err := p.VerifyReceipt(req.Header.Get("X-NetBranch-Backend-Operation"), req.Header.Get("X-NetBranch-Intent"), receipts[0])
		if err != nil || receipt.Status != res.StatusCode {
			return 0, nil, "", resourcegate.ErrDenied
		}
		intent.ApplicationReceipt = receipts[0]
	} else if len(receipts) > 0 {
		return 0, nil, "", resourcegate.ErrDenied
	}
	media := res.Header.Get("Content-Type")
	if p.Integrated() && res.StatusCode != 204 && media != "application/json" && media != "application/json; charset=utf-8" {
		return 0, nil, "", resourcegate.ErrDenied
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || len(data) > limit || len(res.Trailer) > 0 || req.Method != "HEAD" && res.ContentLength >= 0 && int64(len(data)) != res.ContentLength {
		clear(data)
		return 0, nil, "", resourcegate.ErrDenied
	}
	return res.StatusCode, data, media, nil
}

// response receives a single bounded HTTP/1.1 message. Check framing before
// net/http can discard a conflicting Content-Length or hidden trailer.
func response(conn io.Reader, req *http.Request) (*http.Response, error) {
	const limit = 1 << 20
	raw := bufio.NewReaderSize(io.LimitReader(conn, limit+32768), 32768)
	var header bytes.Buffer
	fields := make(map[string]bool)
	empty := false
	for {
		line, err := raw.ReadSlice('\n')
		if err != nil || !bytes.HasSuffix(line, []byte("\r\n")) || header.Len()+len(line) > 16384 {
			return nil, resourcegate.ErrDenied
		}
		first := header.Len() == 0
		header.Write(line)
		if first {
			empty = bytes.HasPrefix(line, []byte("HTTP/1.1 204 ")) || bytes.Equal(line, []byte("HTTP/1.1 204\r\n"))
			if !bytes.HasPrefix(line, []byte("HTTP/1.1 ")) {
				return nil, resourcegate.ErrDenied
			}
			continue
		}
		if len(line) == 2 {
			break
		}
		name, value, ok := strings.Cut(string(line[:len(line)-2]), ":")
		name = strings.ToLower(name)
		if !ok || len(name) == 0 || name != strings.TrimSpace(name) {
			return nil, resourcegate.ErrDenied
		}
		switch name {
		case "transfer-encoding", "content-length", "content-type", "x-netbranch-receipt":
			if fields[name] {
				return nil, resourcegate.ErrDenied
			}
			fields[name] = true
			if name == "transfer-encoding" && !strings.EqualFold(strings.TrimSpace(value), "chunked") {
				return nil, resourcegate.ErrDenied
			}
		case "content-encoding", "trailer", "upgrade":
			return nil, resourcegate.ErrDenied
		}
	}
	// A 204 carries no content framing, even when Content-Length is zero.
	// Reject it before net/http can normalize it (RFC 9110, section 8.6).
	if empty && fields["content-length"] || fields["transfer-encoding"] && (empty || fields["content-length"] || req.Method == http.MethodHead) {
		return nil, resourcegate.ErrDenied
	}
	return http.ReadResponse(bufio.NewReader(io.MultiReader(&header, raw)), req)
}
