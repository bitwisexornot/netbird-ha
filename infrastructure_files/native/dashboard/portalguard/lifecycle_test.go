// lifecycle_test.go|infrastructure_files/native/dashboard/portalguard/lifecycle_test.go|rev 4.0.0
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGuardLifecycle(t *testing.T) {
	var calls atomic.Int32
	const origin = "https://example.com"
	const credentials = `{"username":"fixture","password":"synthetic","totp":"000001","peer_sha256":"abababababababababababababababababababababababababababababababab"}`
	const issued = `{"token_type":"Bearer","expires_in":30,"access_token":"aa.bb.cc"}`
	portal := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Host != "example.com" || r.Header.Get("Origin") != origin || r.Method != "POST" ||
			r.Header.Get("Cookie") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Error("portal metadata")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case login:
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != credentials || r.Header.Get("Authorization") != "" {
				t.Error("credential transport")
			}
			_, _ = io.WriteString(w, issued)
		case logout:
			if r.Header.Get("Authorization") != "Bearer aa.bb.cc" || r.ContentLength != 0 {
				t.Error("logout transport")
			}
			_, _ = io.WriteString(w, `{"revoked":true}`)
		default:
			t.Error("unexpected route")
		}
	}))
	portal.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	portal.StartTLS()
	defer portal.Close()
	gw := &gateway{client: portal.Client(), cfg: config{Role: "cli", Replicas: 1, Origin: origin,
		Traefik: endpoint{ServerName: "example.com"}, Portal: endpoint{Address: portal.Listener.Addr().String()}}}
	public := httptest.NewUnstartedServer(gw)
	public.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	public.StartTLS()
	defer public.Close()
	c := public.Client()
	c.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
	send := func(path, from, payload, token string, expect int, body string) {
		t.Helper()
		req, err := http.NewRequest("POST", public.URL+path, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "example.com"
		req.Header.Set("Origin", from)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("X-Forwarded-For", "192.0.2.4")
		if token != "" {
			req.Header.Set("Authorization", token)
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != expect || res.Header.Get("Cache-Control") != "no-store" || body != "" && string(data) != body {
			t.Fatalf("wrong response for %s: %d", path, res.StatusCode)
		}
	}
	send(login, "https://other.example", credentials, "", 403, "")
	send(login, origin, strings.Replace(credentials, "000001", "", 1), "", 400, "")
	send(login, origin, strings.Replace(credentials, "000001", "1", 1), "", 400, "")
	send(login, origin, `{"username":"fixture","password":"synthetic","totp":"000001"}`, "", 400, "")
	send(login, origin, strings.Replace(credentials, "peer_sha256", "mcp_stop_sha256", 1), "", 400, "")
	send(login, origin, credentials, "", 200, issued)
	send(renew, origin, "", "Bearer aa.bb.cc", 404, "")
	send(logout, origin, "", "Bearer aa.bb.cc", 200, `{"revoked":true}`)
	if calls.Load() != 2 {
		t.Fatal("incorrect upstream call count")
	}
}

func TestReplicaCapacity(t *testing.T) {
	for replicas := 1; replicas <= 5; replicas++ {
		admitted := 0
		for range replicas {
			var b budget
			for ip := 1; ip <= 30; ip++ {
				if b.admit(fmt.Sprintf("192.0.2.%d:443", ip), replicas) {
					admitted++
				}
			}
		}
		if admitted != replicas*(25/replicas) || admitted > 25 {
			t.Fatalf("replicas %d admitted %d", replicas, admitted)
		}
	}
}
