// password_test.go|shared/auth/jwt/password_test.go|rev 4.1.0
package jwt

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPortalPasswordBudget(t *testing.T) {
	pinned := &originTransport{host: "localhost", portal: true, transport: &http.Transport{ResponseHeaderTimeout: 10 * time.Second}}
	base := &http.Client{Transport: pinned, Timeout: 10 * time.Second}
	build := func(method, path string) *http.Request {
		req, err := http.NewRequestWithContext(t.Context(), method, "https://localhost"+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	login := build("POST", "/session")
	client := portalClient(base, login)
	tr := client.Transport.(*originTransport)
	if client == base || tr == pinned || tr.transport == pinned.transport || client.Timeout != 30*time.Second || tr.transport.ResponseHeaderTimeout != 28*time.Second {
		t.Fatal("password budget missing")
	}
	bearer := build("POST", "/session")
	bearer.Header.Set("Authorization", "Bearer unrelated")
	empty := build("POST", "/session")
	empty.Body = http.NoBody
	for _, r := range []*http.Request{bearer, empty, build("GET", "/session"), build("POST", "/session/logout"), build("POST", "/session?retry"), build("POST", "/%73ession"), build("POST", "/session/renew")} {
		if portalClient(base, r) != base {
			t.Fatal("unexpected extended timeout", r.Method, r.URL.RequestURI())
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	resp, err := DoPortalRequest(base, login.WithContext(ctx))
	if err == nil {
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Errorf("close unexpected portal response: %v", closeErr)
		}
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatal("ignored caller cancellation", err)
	}
	pinned.portal = false
	if portalClient(base, login) != base || base.Timeout != 10*time.Second || pinned.transport.ResponseHeaderTimeout != 10*time.Second {
		t.Fatal("mutated normal client")
	}
}
