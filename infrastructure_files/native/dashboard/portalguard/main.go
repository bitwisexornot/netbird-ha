// main.go|infrastructure_files/native/dashboard/portalguard/main.go|rev 4.2.0

// Command portalguard protects the four public portal operations before a
// general-purpose proxy can normalize the request target or rewrite headers.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	jwks                     = "/.well-known/jwks.json"
	login                    = "/session"
	renew                    = "/session/token"
	logout                   = "/session/logout"
	dashboardOperationHeader = "X-NetBranch-Operation-ID"
)

var (
	// Interoperability names on the public wire. Never forward upstream
	// diagnostics, cache metadata or unrelated application headers.
	publicationHeaders = [...]string{
		"X-WAVE-JWKS-Version", "X-WAVE-JWKS-Issuer", "X-WAVE-JWKS-Purpose",
		"X-WAVE-JWKS-Epoch", "X-WAVE-JWKS-SHA256",
	}
	errInvalid         = errors.New("invalid gateway input")
	silent             = log.New(io.Discard, "", 0)
	dns                = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	bearer             = regexp.MustCompile(`^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	factor             = regexp.MustCompile(`^[0-9]{0,10}$`)
	dashboardOperation = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)
	retired            = regexp.MustCompile(`(?i)^/(?:auth|setup|install|invite|nb-auth|nb-silent-auth|oauth2|mcp|reverse-proxy|\.well-known|peer/rdp|management\.ProxyService|api/(?:auth|identity-providers|instance|setup|mcp|oauth2|reverse-proxies|services|ssh|users/invites))(?:[./]|$)`)
)

type endpoint struct {
	Address    string `json:"address"`
	ServerName string `json:"serverName"`
	CA         string `json:"ca"`
}
type config struct {
	Version     int      `json:"version"`
	Role        string   `json:"role"`
	Replicas    int      `json:"replicas"`
	Origin      string   `json:"publicOrigin"`
	Listen      string   `json:"listen"`
	Readiness   string   `json:"readiness"`
	Certificate string   `json:"certificate"`
	Portal      endpoint `json:"portal"`
	Traefik     endpoint `json:"traefik"`
}

func file(name string, limit int64, secret bool) ([]byte, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return nil, errInvalid
	}
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0022 != 0 || info.Size() < 1 || info.Size() > limit ||
		secret && info.Mode()&0077 != 0 {
		return nil, errInvalid
	}
	return os.ReadFile(name)
}

// parseObject keeps the wire keys case-sensitive, rejects duplicates (including
// escaped aliases) and never reports malformed input back to the caller.
func parseObject(data []byte, required ...string) (map[string]json.RawMessage, error) {
	if !utf8.Valid(data) {
		return nil, errInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errInvalid
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		var value json.RawMessage
		if err != nil || !ok || fields[key] != nil || decoder.Decode(&value) != nil {
			return nil, errInvalid
		}
		fields[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, errInvalid
	}
	if _, err := decoder.Token(); err != io.EOF || len(fields) != len(required) {
		return nil, errInvalid
	}
	for _, name := range required {
		if fields[name] == nil {
			return nil, errInvalid
		}
	}
	return fields, nil
}

func load(name string) (config, error) {
	var cfg config
	b, err := file(name, 8192, false)
	if err != nil {
		return cfg, errInvalid
	}
	fields, err := parseObject(b, "version", "role", "replicas", "publicOrigin", "listen", "readiness", "certificate", "portal", "traefik")
	if err != nil || json.Unmarshal(b, &cfg) != nil || cfg.Version != 2 || (cfg.Role != "dashboard" && cfg.Role != "cli") || cfg.Replicas < 1 || cfg.Replicas > 5 {
		return cfg, errInvalid
	}
	for _, key := range []string{"portal", "traefik"} {
		if _, err := parseObject(fields[key], "address", "serverName", "ca"); err != nil {
			return cfg, errInvalid
		}
	}
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.User != nil || !dns.MatchString(u.Hostname()) || len(u.Hostname()) > 253 ||
		cfg.Origin != "https://"+u.Host || u.Port() == "443" || strings.HasSuffix(u.Host, ":") ||
		cfg.Traefik.ServerName != u.Hostname() {
		return cfg, errInvalid
	}
	pub, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil || pub.Port() == 0 || pub.Addr().Zone() != "" || pub.Addr().IsMulticast() ||
		pub.Port() == 443 && u.Port() != "" || pub.Port() != 443 && u.Port() != port(cfg.Listen) {
		return cfg, errInvalid
	}
	ready, err := netip.ParseAddrPort(cfg.Readiness)
	if err != nil || !ready.Addr().IsLoopback() || ready.Port() < 1024 || ready.Port() == pub.Port() {
		return cfg, errInvalid
	}
	for _, ep := range []endpoint{cfg.Traefik, cfg.Portal} {
		addr, err := netip.ParseAddrPort(ep.Address)
		if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" || addr.Addr().Is4In6() ||
			!(addr.Addr().IsLoopback() || ep == cfg.Portal && addr.Addr().IsPrivate()) ||
			!dns.MatchString(ep.ServerName) || len(ep.ServerName) > 253 || addr == ready ||
			addr.Addr().IsLoopback() && addr.Port() == pub.Port() {
			return cfg, errInvalid
		}
	}
	if cfg.Portal.Address == cfg.Traefik.Address {
		return cfg, errInvalid
	}
	return cfg, nil
}

func port(address string) string { _, p, _ := net.SplitHostPort(address); return p }

func transport(ep endpoint, portal bool) (*http.Transport, error) {
	pool := x509.NewCertPool()
	b, err := file(ep.CA, 1<<20, false)
	if err != nil || !pool.AppendCertsFromPEM(b) {
		return nil, errInvalid
	}
	return &http.Transport{
		TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS13, ServerName: ep.ServerName, RootCAs: pool},
		DialContext:        (&net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		DisableCompression: true, TLSHandshakeTimeout: 4 * time.Second,
		// A fresh HTTP/1 connection per portal operation precludes transparent
		// retries of credentials after stale keep-alive or HTTP/2 stream errors.
		DisableKeepAlives: portal, ForceAttemptHTTP2: !portal,
		MaxResponseHeaderBytes: 32768, IdleConnTimeout: 90 * time.Second,
	}, nil
}

type budget struct {
	sync.Mutex
	byIP map[string][]time.Time
	all  []time.Time
}

func recent(list []time.Time, now time.Time) []time.Time {
	for len(list) > 0 && now.Sub(list[0]) >= time.Minute {
		list = list[1:]
	}
	return list
}

func (b *budget) admit(remote string, replicas int) bool {
	ip, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	b.Lock()
	defer b.Unlock()
	now := time.Now()
	if b.byIP == nil {
		b.byIP = make(map[string][]time.Time)
	}
	for k, v := range b.byIP {
		if v = recent(v, now); len(v) == 0 {
			delete(b.byIP, k)
		} else {
			b.byIP[k] = v
		}
	}
	b.all = recent(b.all, now)
	// One downstream portal sees the gateway TCP peer. Leave headroom
	// beneath its aggregate 30-attempt budget even with many clients.
	if len(b.byIP[ip]) >= 5/replicas || len(b.all) >= 25/replicas {
		return false
	}
	b.byIP[ip] = append(b.byIP[ip], now)
	b.all = append(b.all, now)
	return true
}

type gateway struct {
	cfg      config
	client   *http.Client
	backend  http.Handler
	socket   http.Handler
	attempts budget
	ready    atomic.Bool
}

func problem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func newGateway(cfg config) (*gateway, error) {
	pt, err := transport(cfg.Portal, true)
	if err != nil {
		return nil, err
	}
	tt, err := transport(cfg.Traefik, false)
	if err != nil {
		return nil, err
	}
	authority := strings.TrimPrefix(cfg.Origin, "https://")
	proxy := &httputil.ReverseProxy{Transport: tt, ErrorLog: silent,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "https", Host: cfg.Traefik.Address})
			r.Out.Host = authority
			for name := range r.Out.Header {
				lower := strings.ToLower(name)
				if strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-real-") ||
					lower == "cookie" || lower == "forwarded" || lower == "proxy-authorization" {
					r.Out.Header.Del(name)
				}
			}
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Set-Cookie")
			if strings.HasPrefix(r.Request.URL.Path, "/api/") {
				r.Header.Set("Cache-Control", "no-store")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { problem(w, 502, "outcome_unknown") },
	}
	// RFC 6455 requires HTTP/1.1 Upgrade at the upstream edge.
	socket := *proxy
	wsTransport := tt.Clone()
	wsTransport.ForceAttemptHTTP2 = false
	wsTransport.Protocols = new(http.Protocols)
	wsTransport.Protocols.SetHTTP1(true)
	socket.Transport = wsTransport
	return &gateway{cfg: cfg, backend: proxy, socket: &socket, client: &http.Client{
		Transport: pt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	h := r.Header
	p := r.URL.Path
	if r.Host != strings.TrimPrefix(g.cfg.Origin, "https://") || r.TLS == nil ||
		r.TLS.ServerName != g.cfg.Traefik.ServerName || r.TLS.Version != tls.VersionTLS13 {
		problem(w, 403, "invalid_host")
		return
	}
	if r.URL.IsAbs() || !strings.HasPrefix(r.RequestURI, "/") || strings.ContainsAny(p, "\\;\x00") ||
		path.Clean(p) != p && path.Clean(p)+"/" != p ||
		strings.Contains(r.URL.EscapedPath(), "%") && !strings.HasPrefix(r.URL.EscapedPath(), "/_next/static/") {
		problem(w, 400, "invalid_request")
		return
	}
	for _, key := range []string{"Origin", "Authorization", "Accept", "Content-Type", "Content-Length"} {
		if len(h.Values(key)) > 1 {
			problem(w, 400, "invalid_request")
			return
		}
	}
	// Only an ordinary Dashboard JSON sign-in may carry a native operation
	// reference. Validate before routing, so no other backend receives it.
	if values := h.Values(dashboardOperationHeader); len(values) != 0 &&
		(g.cfg.Role != "dashboard" || p != login || r.RequestURI != login || r.Method != http.MethodPost ||
			len(values) != 1 || !dashboardOperation.MatchString(values[0])) {
		problem(w, 400, "invalid_request")
		return
	}
	if strings.HasPrefix(strings.ToLower(p), "/private") || (g.cfg.Role == "cli" && p != jwks && p != login && p != logout) {
		problem(w, 404, "not_found")
		return
	}
	if p == jwks || strings.HasPrefix(strings.ToLower(p), "/session") {
		g.portal(w, r)
		return
	}
	// Keep the human-owned administrative readout and emergency stop
	// distinct from the private mutual-TLS tool listener.
	if strings.HasPrefix(strings.ToLower(p), "/api/mcp") &&
		(p != "/api/mcp-admin" || r.RequestURI != p ||
			(r.Method != http.MethodGet && r.Method != http.MethodPost) ||
			!strings.HasPrefix(h.Get("Authorization"), "Bearer ") ||
			(r.Method == http.MethodPost && h.Get("Origin") != g.cfg.Origin)) {
		problem(w, 404, "not_found")
		return
	}
	if retired.MatchString(p) || r.Method == "CONNECT" || r.Method == "TRACE" {
		problem(w, 404, "not_found")
		return
	}
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, "/peer/") || strings.HasSuffix(lower, ".wasm") || strings.HasSuffix(lower, "wasm_exec.js") {
		if (p != "/peer/ssh" && p != "/peer/vnc" && p != "/netbranch.wasm" && p != "/wasm_exec.js") ||
			(r.Method != http.MethodGet && r.Method != http.MethodHead) {
			problem(w, http.StatusNotFound, "not_found")
			return
		}
	}
	if strings.HasSuffix(lower, "/temporary-access") &&
		(r.Method != http.MethodPost || h.Get("Origin") != g.cfg.Origin || !strings.HasPrefix(h.Get("Authorization"), "Bearer ") || r.RequestURI != p) {
		problem(w, http.StatusForbidden, "access_denied")
		return
	}
	if h.Get("Upgrade") != "" {
		if g.socket == nil || r.Method != http.MethodGet || !strings.EqualFold(h.Get("Upgrade"), "websocket") ||
			(p != "/ws-proxy/management" && p != "/ws-proxy/signal" && p != "/relay") ||
			(h.Get("Origin") != "" && h.Get("Origin") != g.cfg.Origin) || h.Get("Cookie") != "" {
			problem(w, http.StatusForbidden, "access_denied")
			return
		}
		g.socket.ServeHTTP(w, r)
		return
	}
	if strings.HasPrefix(p, "/api/") {
		if h.Get("Origin") != "" && h.Get("Origin") != g.cfg.Origin || r.Method == "OPTIONS" {
			problem(w, 403, "access_denied")
			return
		}
	} else if len(h.Values("Authorization")) != 0 {
		problem(w, 403, "access_denied")
		return
	}
	g.backend.ServeHTTP(w, r)
}

var commitmentDigest = regexp.MustCompile("^[a-f0-9]{64}$")

// Parse exactly one role-specific form. Only an interactive CLI generation
// may carry a peer digest. Dashboard step-up binds an operation instead.
func credentials(b []byte, role string) bool {
	var fields map[string]json.RawMessage
	var err error
	var commitment string
	switch role {
	case "cli":
		commitment = "peer_sha256"
		fields, err = parseObject(b, "username", "password", "totp", commitment)
	case "dashboard":
		fields, err = parseObject(b, "username", "password", "totp")
		if err != nil {
			commitment = "mcp_stop_sha256"
			fields, err = parseObject(b, "username", "password", "totp", commitment)
		}
	default:
		return false
	}
	if err != nil {
		return false
	}
	value := make(map[string]string)
	for k, raw := range fields {
		var s string
		if len(raw) < 2 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
			return false
		}
		value[k] = s
	}
	if commitment != "" && (len(value["totp"]) < 6 || !commitmentDigest.MatchString(value[commitment]) ||
		value[commitment] == strings.Repeat("0", 64)) {
		return false
	}
	return len(value["username"]) > 0 && len(value["username"]) <= 256 &&
		len(value["password"]) > 0 && len(value["password"]) <= 1024 && factor.MatchString(value["totp"])
}

// Only an exact POST /session invokes the interactive password verifier.
// Preserve a bounded response margin after the upstream deadline. Never
// spend this larger budget on bearer rotation, logout or key publication.
func portalDeadlines(path string) (upstream, response time.Duration) {
	if path == login {
		return 26 * time.Second, 27 * time.Second
	}
	return 10 * time.Second, 12 * time.Second
}

func (g *gateway) portal(w http.ResponseWriter, r *http.Request) {
	p, h := r.URL.Path, r.Header
	if r.RequestURI != p || p != jwks && p != login && p != renew && p != logout ||
		p == jwks && r.Method != "GET" || p != jwks && r.Method != "POST" {
		problem(w, 404, "not_found")
		return
	}
	if len(r.TransferEncoding) > 0 || len(r.Trailer) > 0 || r.ContentLength < 0 ||
		r.ContentLength > 8192 || p != login && r.ContentLength != 0 {
		problem(w, 400, "invalid_request")
		return
	}
	for _, key := range []string{"Content-Encoding", "Cookie", "Expect", "Proxy-Authorization", "Upgrade", "Trailer"} {
		if len(h.Values(key)) != 0 {
			problem(w, 400, "invalid_request")
			return
		}
	}
	if p != jwks && h.Get("Origin") != g.cfg.Origin {
		problem(w, 403, "access_denied")
		return
	}
	if p != jwks && h.Get("Accept") != "application/json" {
		problem(w, 406, "json_response_required")
		return
	}
	if (p == login || p == jwks) && len(h.Values("Authorization")) > 0 ||
		p != login && p != jwks && !bearer.MatchString(h.Get("Authorization")) {
		problem(w, 400, "invalid_request")
		return
	}
	rc := http.NewResponseController(w)
	var body []byte
	if p == login {
		if h.Get("Content-Type") != "application/json" {
			problem(w, 415, "unsupported_media_type")
			return
		}
		if !g.attempts.admit(r.RemoteAddr, g.cfg.Replicas) {
			problem(w, 429, "rate_limited")
			return
		}
		if rc.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
			problem(w, 503, "temporarily_unavailable")
			return
		}
		defer releaseDeadline(rc.SetReadDeadline)
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		defer clear(body)
		if err != nil || !credentials(body, g.cfg.Role) {
			problem(w, 400, "invalid_request")
			return
		}
		if h.Get(dashboardOperationHeader) != "" {
			// A stop confirmation is a different duty and must never
			// create an ordinary Dashboard reconciliation reference.
			if _, err := parseObject(body, "username", "password", "totp"); err != nil {
				problem(w, 400, "invalid_request")
				return
			}
		}
	}
	// Refuse unsupported writers before issuing a credential operation.
	_, response := portalDeadlines(p)
	cutoff := time.Now().Add(response)
	if rc.SetWriteDeadline(cutoff) != nil {
		problem(w, 503, "temporarily_unavailable")
		return
	}
	defer releaseDeadline(rc.SetWriteDeadline)
	status, headers, data, err := g.send(r.Context(), p, body, h.Get("Authorization"), h.Get(dashboardOperationHeader))
	defer clear(data)
	if err != nil {
		problem(w, 503, "outcome_unknown")
		return
	}
	if p == jwks && status == http.StatusOK {
		for _, name := range publicationHeaders {
			w.Header().Set(name, headers.Get(name))
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Context().Err() != nil || !time.Now().Before(cutoff) {
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	if n, e := w.Write(data); e != nil || n != len(data) || rc.Flush() != nil || !time.Now().Before(cutoff) {
		panic(http.ErrAbortHandler)
	}
}

func releaseDeadline(set func(time.Time) error) {
	if set(time.Time{}) != nil {
		panic(http.ErrAbortHandler)
	}
}

func (g *gateway) send(ctx context.Context, p string, body []byte, auth, operation string) (int, http.Header, []byte, error) {
	upstream, _ := portalDeadlines(p)
	ctx, cancel := context.WithTimeout(ctx, upstream)
	defer cancel()
	method := "POST"
	limit := int64(32768)
	if p == jwks {
		method = "GET"
		limit = 128 << 10
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+g.cfg.Portal.Address+p, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, errInvalid
	}
	req.Host = strings.TrimPrefix(g.cfg.Origin, "https://")
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Cache-Control", "no-cache")
	if p != jwks {
		req.Header.Set("Origin", g.cfg.Origin)
	}
	if p == login {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if operation != "" {
		if g.cfg.Role != "dashboard" || p != login || !dashboardOperation.MatchString(operation) {
			return 0, nil, nil, errInvalid
		}
		req.Header.Set(dashboardOperationHeader, operation)
	}
	res, err := g.client.Do(req)
	if err != nil {
		return 0, nil, nil, errInvalid
	}
	defer res.Body.Close()
	h := res.Header
	if res.StatusCode != 200 && (res.StatusCode < 400 || res.StatusCode > 599) ||
		len(h.Values("Content-Type")) != 1 || len(h.Values("Set-Cookie")) != 0 ||
		len(h.Values("Content-Encoding")) != 0 || len(h.Values("Location")) != 0 ||
		!strings.EqualFold(h.Get("Content-Type"), "application/json") &&
			!strings.EqualFold(h.Get("Content-Type"), "application/json; charset=utf-8") {
		return 0, nil, nil, errInvalid
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(b)) > limit || len(res.Trailer) > 0 {
		return 0, nil, nil, errInvalid
	}
	keys := []string{"access_token", "token_type", "expires_in"}
	switch {
	case res.StatusCode != 200:
		keys = []string{"error"}
	case p == jwks:
		keys = []string{"keys"}
	case p == logout:
		keys = []string{"revoked"}
	}
	fields, err := parseObject(b, keys...)
	if err != nil {
		return 0, nil, nil, errInvalid
	}
	switch {
	case res.StatusCode != 200:
		switch string(fields["error"]) {
		case `"mfa_required"`, `"mfa_invalid"`, `"invalid_credentials"`, `"invalid_token"`, `"access_denied"`, `"invalid_request"`, `"rate_limited"`, `"temporarily_unavailable"`, `"outcome_unknown"`, `"unsupported_media_type"`, `"json_response_required"`:
		default:
			return 0, nil, nil, errInvalid
		}
	case p == jwks:
		if ages := h.Values("Age"); len(ages) > 1 || len(ages) == 1 && ages[0] != "0" {
			return 0, nil, nil, errInvalid
		}
		for _, name := range publicationHeaders {
			if len(h.Values(name)) != 1 || h.Get(name) == "" {
				return 0, nil, nil, errInvalid
			}
		}
		var published []json.RawMessage
		if json.Unmarshal(fields["keys"], &published) != nil || len(published) == 0 {
			return 0, nil, nil, errInvalid
		}
	case p == logout:
		if string(fields["revoked"]) != "true" {
			return 0, nil, nil, errInvalid
		}
	default:
		var token string
		var lifetime int
		if json.Unmarshal(fields["access_token"], &token) != nil || !bearer.MatchString("Bearer "+token) ||
			string(fields["token_type"]) != `"Bearer"` || json.Unmarshal(fields["expires_in"], &lifetime) != nil ||
			lifetime < 1 || lifetime > 3600 {
			return 0, nil, nil, errInvalid
		}
	}
	return res.StatusCode, h, b, nil
}

func run(ctx context.Context, cfg config, keyFile string) error {
	g, err := newGateway(cfg)
	if err != nil {
		return err
	}
	cert, err := file(cfg.Certificate, 1<<20, false)
	if err != nil {
		return err
	}
	key, err := file(keyFile, 65536, true)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || pair.Leaf == nil || pair.Leaf.VerifyHostname(cfg.Traefik.ServerName) != nil {
		return errInvalid
	}
	public := &http.Server{Addr: cfg.Listen, Handler: g, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 32768, ErrorLog: silent,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}}
	probe := &http.Server{Addr: cfg.Readiness, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, ErrorLog: silent,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" && r.RequestURI == "/ready" && g.ready.Load() {
				w.WriteHeader(204)
				return
			}
			w.WriteHeader(503)
		})}
	done := make(chan error, 2)
	go func() { done <- public.ListenAndServeTLS("", "") }()
	go func() { done <- probe.ListenAndServe() }()
	defer public.Close()
	defer probe.Close()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		status, _, _, err := g.send(ctx, jwks, nil, "", "")
		g.ready.Store(status == 200 && err == nil)
		select {
		case <-ctx.Done():
			stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return public.Shutdown(stop)
		case err := <-done:
			return err
		case <-tick.C:
		}
	}
}

func main() {
	profile := flag.String("config", "", "absolute protected gateway profile path")
	key := flag.String("key", "", "absolute TLS key file path")
	flag.Parse()
	cfg, err := load(*profile)
	if err != nil || flag.NArg() != 0 {
		log.Fatal("invalid gateway profile")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = run(ctx, cfg, *key)
	cancel()
	if err != nil {
		log.Fatal("gateway unavailable")
	}
}
