// role_test.go|infrastructure_files/native/dashboard/portalguard/role_test.go|rev 4.0.0
package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCLIRoutesAndQuota(t *testing.T) {
	var b budget
	if !b.admit("192.0.2.1:80", 2) || !b.admit("192.0.2.1:443", 2) || b.admit("192.0.2.1:8443", 2) {
		t.Fatal("unexpected caller allocation")
	}
	g := gateway{cfg: config{Role: "cli", Replicas: 2, Origin: "https://login.example", Traefik: endpoint{ServerName: "login.example"}}}
	for _, p := range []string{"/session/token", "/api/users", "/private/v1/decide", "/", "/session?alt=token"} {
		r := httptest.NewRequest("POST", p, nil)
		r.Host = "login.example"
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: "login.example"}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Fatalf("route %s gave %d", p, w.Code)
		}
	}
}

func TestAdminRouteBoundary(t *testing.T) {
	g := gateway{cfg: config{Role: "dashboard", Origin: "https://console.example", Traefik: endpoint{ServerName: "console.example"}},
		backend: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })}
	for _, tc := range []struct {
		method, path, scheme, origin string
		status                       int
	}{
		{"GET", "/api/mcp-admin", "Bearer", "", 204},
		{"POST", "/api/mcp-admin", "Bearer", g.cfg.Origin, 204},
		{"POST", "/api/mcp-admin", "Bearer", "", 404},
		{"GET", "/api/MCP-admin", "Bearer", "", 404},
		{"GET", "/api/mcp-admin?alt", "Bearer", "", 404},
		{"POST", "/api/mcp", "Bearer", g.cfg.Origin, 404},
		{"GET", "/api/mcp-admin/export", "Bearer", "", 404},
		{"GET", "/api/mcp-admin", "MCP", "", 404},
		{"PUT", "/api/mcp-admin", "Bearer", g.cfg.Origin, 404},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Host = "console.example"
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: r.Host}
		r.Header.Set("Authorization", tc.scheme+" fixture")
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%s %s gave %d", tc.method, tc.path, w.Code)
		}
	}
}

func TestStopConfirmationInput(t *testing.T) {
	approved := []byte(`{"username":"operator","password":"fixture","totp":"123456","mcp_stop_sha256":"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"}`)
	if !credentials(approved, "dashboard") || credentials(approved, "cli") {
		t.Fatal("scope")
	}
	if credentials([]byte(`{"username":"operator","password":"fixture","totp":"123456","mcp_stop_sha256":"0"}`), "dashboard") {
		t.Fatal("invalid approval")
	}
}

func TestPeerCommitmentBoundary(t *testing.T) {
	const base = `{"username":"fixture","password":"synthetic","totp":"123456"`
	const field = `,"peer_sha256":"`
	digest := strings.Repeat("ab", 32)
	body := base + field + digest + `"}`
	if !credentials([]byte(body), "cli") || credentials([]byte(body), "dashboard") ||
		credentials([]byte(body), "") || !credentials([]byte(base+"}"), "dashboard") {
		t.Fatal("peer digest must be required only on CLI")
	}
	for _, bad := range []string{
		base + "}", base + field + digest + `"` + field + digest + `"}`,
		base + field + digest + `","mcp_stop_sha256":"` + digest + `"}`,
		base + field + strings.ToUpper(digest) + `"}`, base + field + strings.Repeat("0", 64) + `"}`,
		base + field + digest[1:] + `"}`, base + `,"peer_sha256":null}`,
		strings.Replace(body, "123456", "", 1), strings.Replace(body, "123456", "12345x", 1),
	} {
		if credentials([]byte(bad), "cli") {
			t.Fatal("invalid CLI binding or second factor")
		}
	}
}
