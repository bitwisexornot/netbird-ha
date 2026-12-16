// host_test.go|infrastructure_files/native/dashboard/portalguard/host_test.go|rev 4.1.0
package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHostPageBoundary(t *testing.T) {
	accept := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	const origin = "https://console.example"
	g := gateway{cfg: config{Role: "dashboard", Origin: origin, Traefik: endpoint{ServerName: "console.example"}}, backend: accept, socket: accept}
	for _, tc := range []struct {
		method, path, origin, upgrade string
		status                        int
	}{
		{"GET", "/peer/ssh?id=peer", "", "", 204},
		{"GET", "/peer/vnc", "", "", 204},
		{"GET", "/peer/rdp", "", "", 404},
		{"GET", "/oauth2", "", "", 404},
		{"GET", "/nb-auth", "", "", 404},
		{"GET", "/nb-silent-auth", "", "", 404},
		{"GET", "/peer/ssh/extra", "", "", 404},
		{"GET", "/netbranch.wasm", "", "", 204},
		{"GET", "/other.wasm", "", "", 404},
		{"POST", "/api/peers/peer/temporary-access", origin, "", 204},
		{"POST", "/api/peers/peer/temporary-access", "https://other.example", "", 403},
		{"GET", "/relay", origin, "websocket", 204},
		{"GET", "/ws-proxy/management", origin, "websocket", 204},
		{"GET", "/ws-proxy/signal", origin, "websocket", 204},
		{"GET", "/relay", "https://other.example", "websocket", 403},
		{"GET", "/peer/ssh", origin, "websocket", 403},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Host = "console.example"
		req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: req.Host}
		if tc.method == "POST" {
			req.Header.Set("Authorization", "Bearer aa.bb.cc")
		}
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.upgrade != "" {
			req.Header.Set("Upgrade", tc.upgrade)
		}
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s %s gave %d", tc.method, tc.path, rec.Code)
		}
	}
}

func TestPortalDeadlines(t *testing.T) {
	for _, path := range []string{login, renew, logout, jwks, "/session/", "/session?x=1", "/session/token/extra"} {
		upstream, response := portalDeadlines(path)
		wantUpstream, wantResponse := 10*time.Second, 12*time.Second
		if path == login {
			wantUpstream, wantResponse = 26*time.Second, 27*time.Second
		}
		if upstream != wantUpstream || response != wantResponse {
			t.Fatalf("%s got %s, %s", path, upstream, response)
		}
	}
}
