// role_test.go|infrastructure_files/native/dashboard/portalguard/role_test.go|rev 2.0.0
package main

import (
	"crypto/tls"
	"net/http/httptest"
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
