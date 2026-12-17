// operation_test.go|infrastructure_files/native/dashboard/portalguard/operation_test.go|rev 4.2.0
package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDashboardOperationForwarding(t *testing.T) {
	const origin = "https://example.com"
	const reference = "21b35428-2007-4d83-987a-e395bd357def"
	const body = `{"username":"fixture","password":"synthetic","totp":"000001"}`
	var calls atomic.Int32
	portal := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := calls.Add(1)
		values := r.Header.Values(dashboardOperationHeader)
		switch count {
		case 1:
			if len(values) != 1 || values[0] != reference {
				t.Error("native operation reference not forwarded exactly once")
			}
		case 2:
			if len(values) != 0 {
				t.Error("ordinary browser sign-in was given a reference")
			}
		default:
			t.Error("unapproved upstream request")
		}
		if r.Host != "example.com" || r.Header.Get("Origin") != origin || r.URL.Path != login ||
			r.Method != http.MethodPost || r.Header.Get("Authorization") != "" {
			t.Error("request transport")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != body {
			t.Error("request body changed")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"token_type":"Bearer","expires_in":30,"access_token":"aa.bb.cc"}`)
	}))
	portal.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	portal.StartTLS()
	defer portal.Close()

	for _, role := range []string{"dashboard", "cli"} {
		gw := &gateway{client: portal.Client(), cfg: config{Role: role, Replicas: 1, Origin: origin,
			Traefik: endpoint{ServerName: "example.com"}, Portal: endpoint{Address: portal.Listener.Addr().String()}},
			backend: http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				t.Error("operation forwarded to ordinary backend")
			})}
		public := httptest.NewUnstartedServer(gw)
		public.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		public.StartTLS()
		c := public.Client()
		c.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
		send := func(method, path, payload string, ids []string, expect int) {
			t.Helper()
			req, err := http.NewRequest(method, public.URL+path, strings.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "example.com"
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			for _, id := range ids {
				req.Header.Add(dashboardOperationHeader, id)
			}
			res, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != expect || len(res.Header.Values(dashboardOperationHeader)) != 0 {
				t.Fatalf("%s %s %s returned %d, want %d", role, method, path, res.StatusCode, expect)
			}
			_, _ = io.Copy(io.Discard, res.Body)
		}
		send("GET", jwks, "", []string{reference}, 400)
		send("POST", login+"?x=1", body, []string{reference}, 400)
		send("POST", logout, "", []string{reference}, 400)
		send("POST", "/api/peers", "", []string{reference}, 400)
		send("POST", login, body, []string{reference, reference}, 400)
		send("POST", login, body, []string{""}, 400)
		send("POST", login, body, []string{strings.ToUpper(reference)}, 400)
		send("POST", login, body, []string{strings.Replace(reference, "-4d83-", "-1d83-", 1)}, 400)
		send("POST", login, body, []string{strings.Replace(reference, "-987a-", "-487a-", 1)}, 400)
		if role == "dashboard" {
			stop := strings.TrimSuffix(body, "}") + `,"mcp_stop_sha256":"` + strings.Repeat("a", 64) + `"}`
			send("POST", login, stop, []string{reference}, 400)
			send("POST", login, body, []string{reference}, 200)
			send("POST", login, body, nil, 200)
		} else {
			cli := strings.TrimSuffix(body, "}") + `,"peer_sha256":"` + strings.Repeat("b", 64) + `"}`
			send("POST", login, cli, []string{reference}, 400)
		}
		public.Close()
	}
	if calls.Load() != 2 {
		t.Fatal("wrong issuer operation count")
	}
}
