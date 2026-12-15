// validator_test.go|shared/auth/jwt/validator_test.go|rev 2.0.0

package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const issuer = "https://issuer.example"

type publicKey map[string]string

func signer(t *testing.T, kid string) (*ecdsa.PrivateKey, publicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return key, publicKey{
		"alg": "ES256", "use": "sig", "kty": "EC", "crv": "P-256", "kid": kid,
		"x": base64.RawURLEncoding.EncodeToString(point[1:33]),
		"y": base64.RawURLEncoding.EncodeToString(point[33:]),
	}
}

func marshal(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func publication(t *testing.T, keys ...publicKey) []byte {
	return append(marshal(t, map[string]any{"keys": keys}), '\n')
}

func headers(body []byte, epoch int) http.Header {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "public, max-age=300")
	h.Set("X-WAVE-JWKS-Version", "1")
	h.Set("X-WAVE-JWKS-Issuer", issuer)
	h.Set("X-WAVE-JWKS-Purpose", "sig")
	h.Set("X-WAVE-JWKS-Epoch", strconv.Itoa(epoch))
	digest := sha256.Sum256(body)
	h.Set("X-WAVE-JWKS-SHA256", hex.EncodeToString(digest[:]))
	return h
}

type fixture struct {
	sign    *ecdsa.PrivateKey
	key     publicKey
	profile Profile
	store   EpochStore
	v       *Verifier
	now     time.Time
	hits    atomic.Int32
	handler atomic.Pointer[http.HandlerFunc]
}

func (f *fixture) publish(body []byte, epoch int) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, val := range headers(body, epoch) {
			w.Header()[k] = val
		}
		_, _ = w.Write(body)
	})
	f.handler.Store(&h)
}

func (f *fixture) serve(h http.HandlerFunc) { f.handler.Store(&h) }

func setup(t *testing.T, maxTLS uint16) *fixture {
	t.Helper()
	f := &fixture{now: time.Now()}
	f.sign, f.key = signer(t, "a")
	f.publish(publication(t, f.key), 1)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) > 0 ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
			r.Header.Get("Accept-Encoding") != "identity" || r.Method != http.MethodGet ||
			r.RequestURI != jwksPath {
			t.Error("key request violated transport policy")
			http.Error(w, "", 400)
			return
		}
		(*f.handler.Load())(w, r)
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{MaxVersion: maxTLS}
	s.StartTLS()
	t.Cleanup(s.Close)
	dir := t.TempDir()
	// Match the real enrollment directory even when a guest account has
	// a group-writable default umask.
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	f.profile = Profile{Version: 1, Issuer: issuer, JWKSURL: s.URL + jwksPath, CAFile: file,
		DashboardOrigin: s.URL, ClientOrigin: "https://client.example", Tenant: "alpha",
		RefreshSeconds: 240, MaxStaleSeconds: 300, PeerLeaseSeconds: 900}
	f.store = NewFileEpochStore(filepath.Join(dir, "trusted.epoch"))
	f.v = f.verifier(t)
	return f
}

func (f *fixture) verifier(t *testing.T) *Verifier {
	t.Helper()
	v, err := NewVerifier(f.profile, f.store)
	if err != nil {
		t.Fatal(err)
	}
	v.now = func() time.Time { return f.now }
	v.anchor = f.now
	return v
}

func (f *fixture) verify(t *testing.T, raw, audience string, want error) {
	t.Helper()
	u, token, err := f.v.Verify(t.Context(), raw, audience)
	if err != want {
		t.Fatalf("Verify error = %v, want %v", err, want)
	}
	if err != nil && (token != nil || u.Subject != "") {
		t.Fatal("rejection leaked untrusted identity")
	}
}

func TestVerifierRotationAndWithdrawal(t *testing.T) {
	f := setup(t, 0)
	first := f.token(t, DashboardAudience)
	f.verify(t, first, DashboardAudience, nil)
	a := f.key
	f.sign, f.key = signer(t, "b")
	second := f.token(t, DashboardAudience)
	// A new publication must carry all keys still needed for old tokens.
	f.publish(publication(t, a, f.key), 2)
	f.verify(t, second, DashboardAudience, nil)
	f.verify(t, first, DashboardAudience, nil)
	if f.hits.Load() != 2 {
		t.Fatal("unknown key did not trigger exactly one refresh")
	}
	f.publish(publication(t, f.key), 3)
	if err := f.v.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.verify(t, first, DashboardAudience, ErrToken)
	f.verify(t, second, DashboardAudience, nil)
}

func TestVerifierConcurrentRefresh(t *testing.T) {
	f := setup(t, 0)
	raw := f.token(t, CLIAudience)
	f.verify(t, raw, CLIAudience, nil)
	f.sign, f.key = signer(t, "unknown")
	unknown := f.token(t, CLIAudience)
	run := func(refresh bool) {
		var wg sync.WaitGroup
		for i := 0; i < 24; i++ {
			wg.Go(func() {
				if refresh && i%8 == 0 {
					if err := f.v.Refresh(t.Context()); err != nil {
						t.Errorf("refresh error %v", err)
					}
					return
				}
				value, want := raw, error(nil)
				if i%2 == 0 {
					value, want = unknown, ErrToken
				}
				if _, _, err := f.v.Verify(t.Context(), value, CLIAudience); err != want {
					t.Errorf("verify error = %v, want %v", err, want)
				}
			})
		}
		wg.Wait()
	}
	run(false)
	if got := f.hits.Load(); got != 2 {
		t.Fatalf("concurrent key misses caused %d total requests", got)
	}
	run(true)
}

func TestVerifierHighWaterMark(t *testing.T) {
	f := setup(t, 0)
	raw := f.token(t, DashboardAudience)
	f.verify(t, raw, DashboardAudience, nil)
	old := f.v
	body := publication(t, f.key)
	f.publish(body, 2)
	f.v = f.verifier(t)
	f.verify(t, raw, DashboardAudience, nil)
	if _, _, err := old.Verify(t.Context(), raw, DashboardAudience); err != ErrEpoch {
		t.Fatalf("old HA reader accepted newer peer epoch: %v", err)
	}
	f.publish(body, 1)
	f.v = f.verifier(t)
	f.verify(t, raw, DashboardAudience, ErrEpoch)
	f.publish(append([]byte(" "), body...), 2)
	f.v = f.verifier(t)
	f.verify(t, raw, DashboardAudience, ErrEpoch)
	f.publish(body, 2)
	f.v = f.verifier(t)
	f.verify(t, raw, DashboardAudience, nil)
}

func TestVerifierFreshnessLimits(t *testing.T) {
	f := setup(t, 0)
	raw := f.token(t, CLIAudience)
	f.verify(t, raw, CLIAudience, nil)
	f.serve(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	f.now = f.now.Add(240 * time.Second)
	f.verify(t, raw, CLIAudience, nil)
	f.verify(t, raw, CLIAudience, nil)
	if f.hits.Load() != 2 {
		t.Fatal("missing failed-refresh cooldown")
	}
	f.now = f.now.Add(59 * time.Second)
	f.verify(t, raw, CLIAudience, nil)
	f.now = f.now.Add(time.Second)
	f.verify(t, raw, CLIAudience, ErrUnavailable)
	f.v = f.verifier(t)
	f.verify(t, raw, CLIAudience, ErrUnavailable)
}

func TestVerifierBadPublicationSuspendsAdmissions(t *testing.T) {
	f := setup(t, 0)
	raw := f.token(t, CLIAudience)
	f.verify(t, raw, CLIAudience, nil)
	f.publish([]byte("{\"keys\":[]}\n"), 2)
	if err := f.v.Refresh(t.Context()); err != ErrPublication {
		t.Fatalf("refresh: %v", err)
	}
	f.verify(t, raw, CLIAudience, ErrPublication)
	f.publish(publication(t, f.key), 3)
	f.now = f.now.Add(failureCooldown)
	f.verify(t, raw, CLIAudience, nil)
	f.now = f.v.anchor.Add(-time.Second)
	f.verify(t, raw, CLIAudience, ErrClock)
	f.now = f.v.anchor
	f.verify(t, raw, CLIAudience, ErrClock)
}

func TestVerifierTransport(t *testing.T) {
	t.Run("older TLS", func(t *testing.T) {
		f := setup(t, tls.VersionTLS12)
		if err := f.v.Refresh(t.Context()); err == nil || f.hits.Load() != 0 {
			t.Fatal("older TLS accepted")
		}
	})
	t.Run("untrusted authority", func(t *testing.T) {
		f := setup(t, 0)
		if err := os.WriteFile(f.profile.CAFile, []byte("no CA"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewVerifier(f.profile, f.store); err != ErrProfile {
			t.Fatal("invalid CA accepted")
		}
	})
	t.Run("wrong origin", func(t *testing.T) {
		f := setup(t, 0)
		if resp, err := f.v.client.Get("https://invalid.example" + jwksPath); err == nil {
			_ = resp.Body.Close()
			t.Fatal("cross-origin request accepted")
		}
	})
	t.Run("timeout", func(t *testing.T) {
		f := setup(t, 0)
		f.v.client.Timeout = 150 * time.Millisecond
		f.serve(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		if err := f.v.Refresh(t.Context()); err != ErrUnavailable {
			t.Fatalf("timeout: %v", err)
		}
	})
	for name, handler := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, jwksPath, http.StatusFound) },
		"oversized": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, strings.Repeat(" ", maxPublicationBytes+1))
		},
		"encoded": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
		},
		"html": func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Type", "text/html") },
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, 0)
			f.serve(handler)
			if err := f.v.Refresh(t.Context()); err != ErrPublication || f.hits.Load() != 1 {
				t.Fatalf("request error %v, hits %d", err, f.hits.Load())
			}
		})
	}
	t.Run("cancelled", func(t *testing.T) {
		f := setup(t, 0)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := f.v.Refresh(ctx); err == nil || f.hits.Load() != 0 {
			t.Fatal("cancelled fetch accepted")
		}
	})
}
