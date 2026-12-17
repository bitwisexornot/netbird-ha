// session_test.go | client/internal/portal/session_test.go | rev 4.2.0
package portal

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/auth/jwt"
	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func TestInputLimitsAndOrigin(t *testing.T) {
	for _, bad := range []Credentials{
		{"", "p", ""}, {"a", "", ""}, {"a", "p", "0000b0"}, {"a", "p", "00012"}, {"a", "p", ""}, {"a", "p", "１２３４"},
		{strings.Repeat("a", 257), "p", ""}, {"a", strings.Repeat("a", 1025), ""}, {"a", "p", "00000000000"},
		{"a", string([]byte{0xff}), ""},
	} {
		if _, err := bad.encode(strings.Repeat("a", 64)); err == nil {
			t.Fatalf("invalid input accepted")
		}
	}
	for _, bad := range []string{"[]", "{}{}", "{\"x\":1,\"x\":1}", "{\"x\":1,\"\\u0078\":1}"} {
		if _, err := decodeObject([]byte(bad)); err == nil {
			t.Errorf("invalid object accepted")
		}
	}
	for _, wrong := range []string{"http://management.local", "https://management.local.invalid", "https://management.local?q", "https://management.local/a", "https://user@management.local"} {
		if matchesOrigin("https://management.local", wrong) {
			t.Fatal("untrusted origin accepted")
		}
	}
	if !matchesOrigin("https://management.local", "https://management.local:443/") {
		t.Error("default HTTPS port mismatch")
	}
}

// A real TLS 1.3 test listener publishes a signed fixture and records the
// complete write sequence without logging any request or token.
func TestNativePortalLifecycle(t *testing.T) {
	const subject = "47fd5c2d-f5b1-4671-bd83-5719bc8d39ee"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	jwks := []byte(fmt.Sprintf("{\"keys\":[{\"alg\":\"ES256\",\"kty\":\"EC\",\"use\":\"sig\",\"crv\":\"P-256\",\"kid\":\"fixture\",\"x\":\"%s\",\"y\":\"%s\"}]}\n", b64(point[1:33]), b64(point[33:])))
	digest := strings.Repeat("a", 64)
	makeToken := func(aud, sub string) string {
		now := time.Now().Unix()
		token := gojwt.NewWithClaims(gojwt.SigningMethodES256, gojwt.MapClaims{"peer_sha256": digest, "iss": "example", "aud": aud, "sub": sub, "iat": now, "exp": now + 900, "preferred_username": "tester", "groups": []string{"engineering"}, "jti": uuid.NewString()})
		token.Header["kid"] = "fixture"
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	first := makeToken(jwt.CLIAudience, subject)
	wrong := []string{makeToken(jwt.DashboardAudience, subject), makeToken(jwt.CLIAudience, uuid.NewString())}
	jti := uuid.NewString()
	now := time.Now().Unix()
	token := gojwt.NewWithClaims(gojwt.SigningMethodES256, gojwt.MapClaims{"iss": "example", "aud": jwt.DashboardAudience, "sub": subject, "iat": now, "exp": now + 3600, "preferred_username": "tester", "groups": []string{"engineering"}, "jti": jti})
	token.Header["kid"] = "fixture"
	dashboard, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	var writes atomic.Int32
	dashboardOperation := uuid.NewString()
	staleOperation := uuid.NewString()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) != 0 {
			t.Error("incorrect TLS")
		}
		if r.URL.Path == "/.well-known/jwks.json" {
			w.Header().Set("Cache-Control", "public, max-age=300")
			for k, v := range map[string]string{"Version": "1", "Issuer": "example", "Purpose": "sig", "Epoch": "1", "SHA256": fmt.Sprintf("%x", sha256.Sum256(jwks))} {
				w.Header().Set("X-WAVE-JWKS-"+k, v)
			}
			_, _ = w.Write(jwks)
			return
		}
		n := writes.Add(1)
		if n == 14 || n == 16 {
			want := dashboardOperation
			if n == 16 {
				want = staleOperation
			}
			if values := r.Header.Values("X-NetBranch-Operation-ID"); len(values) != 1 || values[0] != want {
				t.Error("Dashboard issuance not bound to its operation")
			}
		} else if len(r.Header.Values("X-NetBranch-Operation-ID")) != 0 {
			t.Error("Dashboard operation escaped its issuance request")
		}
		if r.Method != "POST" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Accept") != "application/json" || r.Header.Get("Cookie") != "" {
			t.Error("invalid public request")
		}
		b, _ := io.ReadAll(r.Body)
		raw := first
		switch n {
		case 1, 11, 12:
			if r.URL.Path != "/session" || r.Header.Get("Authorization") != "" || r.Header.Get("Content-Type") != "application/json" || strings.TrimSpace(string(b)) != "{\"username\":\"tester\",\"password\":\"p\",\"totp\":\"000123\",\"peer_sha256\":\""+digest+"\"}" {
				t.Error("incorrect login")
			}
		case 2, 13:
			if r.URL.Path != "/session/logout" || len(b) != 0 || r.Header.Get("Authorization") != "Bearer "+first {
				t.Error("incorrect logout")
			}
			fmt.Fprint(w, "{\"revoked\":true}")
			return
		case 3:
			w.WriteHeader(401)
			fmt.Fprint(w, "{\"error\":\"mfa_invalid\"}")
			return
		case 4, 5:
			raw = wrong[n-4]
		case 6:
			w.Header().Set("Location", "/reject")
			w.WriteHeader(307)
			return
		case 7:
			w.Header().Set("Set-Cookie", "sid=untrusted")
		case 8:
			w.WriteHeader(503)
			fmt.Fprint(w, "{\"error\":\"outcome_unknown\"}")
			return
		case 9:
			w.WriteHeader(401)
			fmt.Fprint(w, "{\"error\":\"mfa_required\"}")
			return
		case 14:
			var input map[string]string
			if r.URL.Path != "/session" || r.Header.Get("Authorization") != "" || json.Unmarshal(b, &input) != nil || len(input) != 3 || input["username"] != "tester" || input["password"] != "p" || input["totp"] != "000123" {
				t.Error("invalid Dashboard request")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": dashboard, "expires_in": 3600, "token_type": "Bearer"})
			return
		case 15:
			if r.URL.Path != "/session/logout" || len(b) != 0 || r.Header.Get("Authorization") != "Bearer "+dashboard {
				t.Error("wrong Dashboard logout")
			}
			fmt.Fprint(w, `{"revoked":true}`)
			return
		case 16:
			// The issuer committed a signed generation, but the client
			// received an unusably short declared remaining lifetime.
			time.Sleep(1100 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": dashboard, "expires_in": 1, "token_type": "Bearer"})
			return
		case 10:
			fmt.Fprint(w, strings.Repeat("a", maxResponse+1))
			return
		default:
			t.Error("unexpected replay")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": raw, "expires_in": 900, "token_type": "Bearer"})
	}))
	defer srv.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	identity := jwt.Profile{Version: 1, Issuer: "example", JWKSURL: srv.URL + "/.well-known/jwks.json", CAFile: ca, DashboardOrigin: "https://dashboard.test", ClientOrigin: srv.URL, Tenant: "alpha", RefreshSeconds: 240, MaxStaleSeconds: 300, PeerLeaseSeconds: 900}
	verifier, err := jwt.NewVerifier(identity, jwt.NewFileEpochStore(filepath.Join(dir, "epoch")))
	if err != nil {
		t.Fatal(err)
	}
	site := &Site{config: profile{Subject: subject, Identity: identity}, verifier: verifier}
	session, err := site.NewSession(digest)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c := Credentials{"tester", "p", "000123"}
	if err := session.Login(ctx, Credentials{"tester", "p", ""}); err != ErrFactorRequired || writes.Load() != 0 {
		t.Fatalf("missing factor submitted: %v", err)
	}
	if err := session.Login(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := session.Login(ctx, c); err != ErrStale {
		t.Fatalf("reused a one-shot session: %v", err)
	}
	backing := session.current.compact
	if len(backing) == 0 {
		t.Fatal("missing active credential")
	}
	if err := session.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	for _, b := range backing {
		if b != 0 {
			t.Fatal("session retained credential bytes")
		}
	}
	if _, err := session.Capability(); err != ErrStale {
		t.Fatal("logged out credential available")
	}
	if err := session.Logout(ctx); err != ErrStale {
		t.Fatal("logged out twice")
	}
	if err := session.Login(ctx, c); err != ErrStale {
		t.Fatal("closed session reopened")
	}
	for _, want := range []error{ErrFactorInvalid, ErrIdentity, ErrIdentity, ErrUnknown, ErrUnknown, ErrUnknown, ErrFactorRequired, ErrUnknown} {
		fresh, err := site.NewSession(digest)
		if err != nil {
			t.Fatal(err)
		}
		if got := fresh.Login(ctx, c); !errors.Is(got, want) || want == ErrIdentity && !errors.Is(got, ErrUnknown) {
			t.Fatalf("got %v, want %v", got, want)
		}
		if _, err := fresh.Capability(); err != ErrStale {
			t.Error("failed login retained a bearer")
		}
		fresh.Close()
	}
	if writes.Load() != 10 {
		t.Fatal("unexpected automatic replay")
	}
	approved := func(_ context.Context, raw string) error {
		if raw != first {
			t.Fatal("wrong peer credential submitted")
		}
		return nil
	}
	if err := site.Enroll(ctx, c, digest, approved); err != nil || writes.Load() != 11 {
		t.Fatalf("retired the active generation after commit: %v", err)
	}
	rejected := func(context.Context, string) error { return ErrDenied }
	if err := site.Enroll(ctx, c, digest, rejected); err != ErrDenied || writes.Load() != 13 {
		t.Fatalf("failed submission did not request retirement: %v", err)
	}
	if err := site.Enroll(ctx, c, strings.Repeat("0", 64), approved); err != ErrInvalid || writes.Load() != 13 {
		t.Fatal("invalid peer commitment submitted")
	}

	identity.DashboardOrigin, identity.ClientOrigin = identity.ClientOrigin, identity.DashboardOrigin
	site.config.Identity = identity
	client, err := jwt.NewPortalTLSClient(identity.DashboardOrigin, ca)
	if err != nil {
		t.Fatal(err)
	}
	host := &Session{site: site, dashboard: true, client: client, operation: dashboardOperation}
	defer host.Close()
	body, err := c.encodeFor("", true)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	started := time.Unix(now-8, 0)
	host.current, err = host.exchange(ctx, "/session", body, grant{}, started)
	if err != nil || host.DashboardID() != jti || !host.current.deadline.Equal(started.Add(time.Hour)) {
		t.Fatalf("Dashboard proof or signed lifetime mismatch: %v", err)
	}
	if err = host.Logout(ctx); err != nil || host.DashboardID() != "" || writes.Load() != 15 {
		t.Fatalf("Dashboard logout failed: %v", err)
	}
	stale := &Session{site: site, dashboard: true, client: client, operation: staleOperation}
	defer stale.Close()
	if got := stale.Login(ctx, c); !errors.Is(got, ErrStale) || !errors.Is(got, ErrUnknown) {
		t.Fatalf("stale issuance outcome: %v", got)
	}
	if _, err := stale.Capability(); err != ErrStale || stale.DashboardID() != "" {
		t.Fatal("stale issuance retained a bearer")
	}
	if err := stale.Login(ctx, c); err != ErrStale || writes.Load() != 16 {
		t.Fatal("stale issuance replayed", err)
	}
}

// A lost issuance response must leave no credential and must not silently
// resend the operation or collect a new password for the same generation.
// The terminal's pre-request reference survives independently of the server
// response and local grant state.
func TestDashboardOperationLostResponse(t *testing.T) {
	const operation = "d7ace27a-0fde-4f1b-8eb7-7ad1eddbd74f"
	var sent atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/session" || r.Method != http.MethodPost ||
			r.Header.Get("X-NetBranch-Operation-ID") != operation ||
			r.Header.Get("Authorization") != "" {
			t.Error("unexpected operation binding")
		}
		sent.Add(1)
		// The request has reached the issuer, but this incomplete response
		// provides no authoritative outcome or usable token to the caller.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, "{")
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	site := &Site{config: profile{Identity: jwt.Profile{DashboardOrigin: srv.URL, CAFile: ca}}}
	client, err := jwt.NewPortalTLSClient(srv.URL, ca)
	if err != nil {
		t.Fatal(err)
	}
	session := &Session{site: site, dashboard: true, client: client, operation: operation}
	defer session.Close()
	credentials := Credentials{"tester", "p", "000123"}
	if got := session.Login(t.Context(), credentials); got != ErrUnknown {
		t.Fatalf("unknown outcome: got %v", got)
	}
	if _, err := session.Capability(); err != ErrStale {
		t.Fatal("interrupted issuance retained a bearer")
	}
	if err := session.Login(t.Context(), credentials); err != ErrStale || sent.Load() != 1 {
		t.Fatal("ambiguous issuance was repeated", err)
	}
	if session.operation != operation || session.DashboardID() != "" {
		t.Fatal("operation reference or terminal grant state changed")
	}
	for _, invalid := range []string{"", strings.ToUpper(operation), "d7ace27a-0fde-1f1b-8eb7-7ad1eddbd74f", "d7ace27a-0fde-4f1b-1eb7-7ad1eddbd74f"} {
		fresh := &Session{site: site, dashboard: true, client: client, operation: invalid}
		if err := fresh.Login(t.Context(), credentials); err != ErrInvalid || sent.Load() != 1 {
			t.Fatal("invalid operation reached the server", err)
		}
		fresh.Close()
	}
}
