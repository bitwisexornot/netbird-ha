// main.go|proxy/cmd/resource-client/main.go|rev 2.1.0

// Command resource-client opens a one-shot interactive, read-only JSON session
// for a single administrator-enrolled application. It cannot select a caller
// provided URL, relay arbitrary methods or grant access to the mesh.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"golang.org/x/term"

	"github.com/netbirdio/netbird/management/server/deployment"
	"github.com/netbirdio/netbird/management/server/issuerstate/transport"
	jwt "github.com/netbirdio/netbird/shared/auth/jwt"
)

var (
	errDenied = errors.New("resource unavailable or outcome uncertain")
	errLogout = errors.New("portal logout unconfirmed, reconcile the session")
	dns       = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	target    = regexp.MustCompile(`^/(?:[A-Za-z0-9_~-]+/)*[A-Za-z0-9_~-]+$`)
	audience  = regexp.MustCompile(`^netbird-proxy-[a-z0-9][a-z0-9-]{0,44}$`)
	code      = regexp.MustCompile(`^[0-9]{6,10}$`)
	appSecret = regexp.MustCompile(`^[!-~]+$`)
)

type endpoint struct {
	IP  string `json:"ip"`
	CA  string `json:"ca"`
	Pin string `json:"leafSHA256"`
}

type profile struct {
	Version       int         `json:"version"`
	Origin        string      `json:"origin"`
	Path          string      `json:"path"`
	Audience      string      `json:"audience"`
	Portal        endpoint    `json:"portal"`
	Overlay       endpoint    `json:"overlay"`
	Public        jwt.Profile `json:"identity"`
	MinimumEpoch  int64       `json:"minimumEpoch"`
	MinimumKeyset string      `json:"minimumKeyset"`
	EpochFile     string      `json:"epochFile"`
	RequireApp    bool        `json:"applicationCredential"`
}

type trust struct {
	jwt.EpochStore
	min    int64
	digest string
}

func (t trust) AcceptEpoch(ctx context.Context, issuer string, epoch int64, digest string) error {
	if epoch < t.min || epoch == t.min && digest != t.digest {
		return errDenied
	}
	return t.EpochStore.AcceptEpoch(ctx, issuer, epoch, digest)
}

func (p profile) validate() bool {
	u, e := url.Parse(p.Origin)
	if e != nil || p.Version != 1 || u.Scheme != "https" || u.User != nil || p.Origin != "https://"+u.Host ||
		!dns.MatchString(u.Hostname()) || len(u.Hostname()) > 253 || !target.MatchString(p.Path) ||
		len(p.Path) > 1024 || !audience.MatchString(p.Audience) || p.Public.Validate() != nil ||
		p.Origin == p.Public.ClientOrigin || p.Origin == p.Public.DashboardOrigin || p.Public.JWKSURL == p.Origin+"/.well-known/jwks.json" ||
		p.MinimumEpoch < 1 || !deployment.ValidHash(p.MinimumKeyset) ||
		!filepath.IsAbs(p.EpochFile) || filepath.Clean(p.EpochFile) != p.EpochFile ||
		!deployment.ValidHash(p.Portal.Pin) || !deployment.ValidHash(p.Overlay.Pin) || p.Portal.Pin == p.Overlay.Pin ||
		p.Portal.CA == p.Overlay.CA || p.Portal.CA == p.Public.CAFile || p.Overlay.CA == p.Public.CAFile {
		return false
	}
	for _, s := range []string{"/private", "/session", "/api/auth", "/oauth2"} {
		if strings.HasPrefix(p.Path, s) {
			return false
		}
	}
	n, e := strconv.ParseUint(u.Port(), 10, 16)
	a, pe := netip.ParseAddr(p.Portal.IP)
	b, be := netip.ParseAddr(p.Overlay.IP)
	return e == nil && n >= 1024 && strconv.FormatUint(n, 10) == u.Port() && pe == nil && be == nil &&
		a.Is4() && a.IsPrivate() && !netip.MustParsePrefix("10.240.0.0/20").Contains(a) &&
		b.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(b)
}

type channel struct {
	origin string
	ip     string
	tls    *tls.Config
	portal bool
}

func pinned(origin string, ep endpoint, ca []byte, portal bool) (channel, error) {
	u, e := url.Parse(origin)
	roots := x509.NewCertPool()
	if e != nil || !roots.AppendCertsFromPEM(ca) {
		return channel{}, errDenied
	}
	config := &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: u.Hostname(), RootCAs: roots, SessionTicketsDisabled: true,
		NextProtos: []string{"http/1.1"},
		VerifyConnection: func(s tls.ConnectionState) error {
			if s.DidResume || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 ||
				deployment.SHA(s.PeerCertificates[0].Raw) != ep.Pin || !time.Now().Add(5*time.Second).Before(s.PeerCertificates[0].NotAfter) {
				return errDenied
			}
			return nil
		},
	}
	return channel{origin: origin, ip: net.JoinHostPort(ep.IP, u.Port()), tls: config, portal: portal}, nil
}

func (ch channel) exchange(ctx context.Context, path string, payload []byte, bearer, app string) ([]byte, error) {
	method := http.MethodGet
	limit := int64(1 << 20)
	if ch.portal {
		method = http.MethodPost
		limit = 32768
		if app != "" || !((path == "/session" && len(payload) > 0 && bearer == "") || (path == "/session/logout" && len(payload) == 0 && bearer != "")) {
			return nil, errDenied
		}
	} else if !target.MatchString(path) || strings.HasPrefix(path, "/session") || strings.HasPrefix(path, "/private") ||
		bearer == "" || len(payload) > 0 || strings.Contains(app, bearer) {
		return nil, errDenied
	}
	req, err := http.NewRequestWithContext(ctx, method, ch.origin+path, bytes.NewReader(payload))
	if err != nil {
		return nil, errDenied
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Origin", ch.origin)
	if len(payload) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if app != "" {
		req.Header.Set("X-Application-Authorization", app)
	}
	if !ch.portal {
		req.Header.Set("X-Request-ID", uuid.NewString())
	}
	// RoundTrip has no redirect or cookie handling and no environment proxy.
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: ch.tls,
		MaxResponseHeaderBytes: 16384, ResponseHeaderTimeout: 5 * time.Second, TLSHandshakeTimeout: 3 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != req.URL.Host {
				return nil, errDenied
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", ch.ip)
		},
	}
	defer tr.CloseIdleConnections()
	res, err := tr.RoundTrip(req)
	if err != nil {
		return nil, errDenied
	}
	defer res.Body.Close()
	h := res.Header
	if res.StatusCode != 200 || len(h.Values("Content-Type")) != 1 ||
		(h.Get("Content-Type") != "application/json" && h.Get("Content-Type") != "application/json; charset=utf-8") ||
		len(h.Values("Set-Cookie")) > 0 || len(h.Values("Location")) > 0 || len(h.Values("Content-Encoding")) > 0 {
		return nil, errDenied
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(data)) > limit || len(res.Trailer) > 0 || !utf8.Valid(data) || !json.Valid(data) {
		clear(data)
		return nil, errDenied
	}
	return data, nil
}

func readTTY(label string, limit int) ([]byte, error) {
	if _, err := os.Stderr.WriteString(label + ": "); err != nil {
		return nil, errDenied
	}
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = os.Stderr.WriteString("\n")
	if err != nil || len(b) < 1 || len(b) > limit || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		clear(b)
		return nil, errDenied
	}
	return b, nil
}

func run(path string) (err error) {
	var p profile
	b, err := deployment.Read(path)
	if err != nil || transport.Decode(b, &p) != nil || !p.validate() || !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stderr.Fd())) {
		return errDenied
	}
	ca1, e1 := deployment.Read(p.Portal.CA)
	ca2, e2 := deployment.Read(p.Overlay.CA)
	if e1 != nil || e2 != nil || bytes.Equal(ca1, ca2) {
		return errDenied
	}
	portal, err := pinned(p.Origin, p.Portal, ca1, true)
	if err != nil {
		return errDenied
	}
	overlay, err := pinned(p.Origin, p.Overlay, ca2, false)
	if err != nil {
		return errDenied
	}
	verify, err := jwt.NewVerifier(p.Public, trust{jwt.NewFileEpochStore(p.EpochFile), p.MinimumEpoch, p.MinimumKeyset})
	if err != nil {
		return errDenied
	}
	_, _ = os.Stderr.WriteString("One read from " + p.Origin + p.Path + " (" + p.Audience + ")\n")
	var app []byte
	if p.RequireApp {
		app, err = readTTY("Separate application credential", 1024)
		if err != nil || !appSecret.Match(app) {
			clear(app)
			return errDenied
		}
		defer clear(app)
	}
	user, err := readTTY("Username", 256)
	if err != nil {
		return errDenied
	}
	defer clear(user)
	password, err := readTTY("Password", 1024)
	if err != nil {
		return errDenied
	}
	defer clear(password)
	otp, err := readTTY("Current TOTP", 10)
	if err != nil || !code.Match(otp) {
		clear(otp)
		return errDenied
	}
	defer clear(otp)
	payload, err := json.Marshal(map[string]string{"username": string(user), "password": string(password), "totp": string(otp)})
	if err != nil {
		return errDenied
	}
	defer clear(payload)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	data, err := portal.exchange(ctx, "/session", payload, "", "")
	clear(payload)
	if err != nil {
		return errDenied
	}
	defer clear(data)
	var grant struct {
		Compact  string `json:"access_token"`
		Type     string `json:"token_type"`
		Lifetime int64  `json:"expires_in"`
	}
	if transport.Decode(data, &grant) != nil || grant.Type != "Bearer" || grant.Lifetime < 1 || grant.Lifetime > 120 || grant.Compact == "" {
		return errDenied
	}
	userAuth, err := verify.VerifyResource(ctx, grant.Compact, p.Audience)
	if err != nil || userAuth.Issuer != p.Public.Issuer || userAuth.Audience != p.Audience {
		return errDenied
	}
	defer func() {
		logout, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		body, e := portal.exchange(logout, "/session/logout", nil, grant.Compact, "")
		defer clear(body)
		var result struct {
			Revoked bool `json:"revoked"`
		}
		if e != nil || transport.Decode(body, &result) != nil || !result.Revoked {
			err = errLogout
		}
	}()
	req, end := context.WithDeadline(ctx, userAuth.ExpiresAt)
	defer end()
	result, err := overlay.exchange(req, p.Path, nil, grant.Compact, string(app))
	if err != nil {
		return errDenied
	}
	defer clear(result)
	if req.Err() != nil || bytes.Contains(result, []byte(grant.Compact)) || (len(app) > 0 && bytes.Contains(result, app)) {
		return errDenied
	}
	_, err = os.Stdout.Write(append(result, '\n'))
	return err
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "-h" || os.Args[1] == "--help") {
		_, _ = os.Stdout.WriteString("Usage: resource-client /absolute/path/to/resource.json\n")
		return
	}
	if len(os.Args) == 2 {
		err := run(os.Args[1])
		if err == nil {
			return
		}
		if errors.Is(err, errLogout) {
			_, _ = os.Stderr.WriteString(errLogout.Error() + "\n")
			os.Exit(2)
		}
	}
	_, _ = os.Stderr.WriteString(errDenied.Error() + "\n")
	os.Exit(1)
}
