// main_test.go|proxy/cmd/resource-client/main_test.go|rev 2.1.0
package main

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	jwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
)

func TestSplitRoutes(t *testing.T) {
	const origin = "https://example.com:8443"
	var portalCalls, apiCalls atomic.Int32
	create := func(handler http.HandlerFunc, portal bool) (channel, *httptest.Server) {
		s := httptest.NewUnstartedServer(handler)
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		s.StartTLS()
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
		ch, err := pinned(origin, endpoint{IP: "10.1.1.4", Pin: deployment.SHA(s.Certificate().Raw)}, ca, portal)
		if err != nil {
			t.Fatal(err)
		}
		// Production accepts only a private address and a separate overlay IP.
		ch.ip = s.Listener.Addr().String()
		return ch, s
	}
	portal, s := create(func(w http.ResponseWriter, r *http.Request) {
		portalCalls.Add(1)
		b, e := io.ReadAll(r.Body)
		if e != nil || r.Method != "POST" || r.TLS.ServerName != "example.com" || r.Host != "example.com:8443" ||
			r.Header.Get("Origin") != origin || r.Header.Get("X-Application-Authorization") != "" {
			t.Error("portal metadata")
		}
		switch r.URL.Path {
		case "/session":
			if string(b) != "{}" || r.Header.Get("Authorization") != "" {
				t.Error("portal login")
			}
		case "/session/logout":
			if len(b) > 0 || r.Header.Get("Authorization") != "Bearer synthetic" {
				t.Error("logout")
			}
		default:
			t.Error("unexpected portal route")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	}, true)
	defer s.Close()
	api, a := create(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer synthetic" || r.Header.Get("X-Application-Authorization") != "app" ||
			r.Host != "example.com:8443" || r.TLS.ServerName != "example.com" || !deployment.ID(r.Header.Get("X-Request-ID")) || r.ContentLength != 0 {
			t.Error("API separation")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, s.URL, http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "{}")
	}, false)
	defer a.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, e := portal.exchange(ctx, "/session", []byte("{}"), "", ""); e != nil {
		t.Fatal(e)
	}
	if _, e := api.exchange(ctx, "/report", nil, "synthetic", "app"); e != nil {
		t.Fatal(e)
	}
	if _, e := portal.exchange(ctx, "/session/logout", nil, "synthetic", ""); e != nil {
		t.Fatal(e)
	}
	if _, e := api.exchange(ctx, "/redirect", nil, "synthetic", "app"); e == nil {
		t.Fatal("redirect")
	}
	if _, e := api.exchange(ctx, "/session", []byte("{}"), "", ""); e == nil {
		t.Fatal("login sent to app")
	}
	if _, e := portal.exchange(ctx, "/report", nil, "synthetic", "app"); e == nil {
		t.Fatal("app credentials sent to portal")
	}
	if portalCalls.Load() != 2 || apiCalls.Load() != 2 {
		t.Fatal("unintended request")
	}
}

func TestClientProfile(t *testing.T) {
	p := profile{Version: 1, Origin: "https://app.example:8443", Path: "/status", Audience: "netbranch-proxy-test",
		Portal: endpoint{"10.1.1.2", "/a", deployment.SHA([]byte("p"))}, Overlay: endpoint{"100.89.0.9", "/b", deployment.SHA([]byte("b"))},
		EpochFile: "/epoch", MinimumKeyset: deployment.SHA([]byte("k")), MinimumEpoch: 1,
		Public: jwt.Profile{Version: 1, Issuer: "https://id.example", Tenant: "t", DashboardOrigin: "https://dashboard.example", ClientOrigin: "https://client.example",
			JWKSURL: "https://id.example/.well-known/jwks.json", CAFile: "/c", RefreshSeconds: 60, MaxStaleSeconds: 120, PeerLeaseSeconds: 600}}
	if !p.validate() {
		t.Fatal("valid rejected")
	}
	for _, tc := range []struct {
		field *string
		value string
	}{
		{&p.Origin, "https://app.example"}, {&p.Path, "/session"}, {&p.Path, "/session/token"}, {&p.Path, "/private/decide"},
		{&p.Path, "/entry?query"}, {&p.Portal.IP, p.Overlay.IP}, {&p.Overlay.IP, p.Portal.IP}, {&p.Overlay.Pin, p.Portal.Pin}, {&p.Portal.CA, p.Overlay.CA},
		{&p.Audience, "netbranch-dashboard"}, {&p.Audience, "netbranch-cli"},
		{&p.Audience, "netbranch-proxy-sales-2"}, {&p.Public.Issuer, "https://id.example/tenant"},
	} {
		old := *tc.field
		*tc.field = tc.value
		if p.validate() {
			t.Fatalf("invalid accepted %q", tc.value)
		}
		*tc.field = old
	}
}
