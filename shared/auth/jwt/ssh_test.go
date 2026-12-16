// ssh_test.go|shared/auth/jwt/ssh_test.go|rev 4.1.0
package jwt

import (
	"strings"
	"testing"
	"time"
)

func TestSSHOfflineAdmission(t *testing.T) {
	f := setup(t, 0)
	token := f.token(t, DashboardAudience)
	check := func(raw string, accept bool) {
		t.Helper()
		hits := f.hits.Load()
		claims, err := f.v.VerifySSH(t.Context(), raw)
		if f.hits.Load() != hits || (err == nil) != accept || (claims.Subject != "") != accept {
			t.Fatal("SSH admission or offline trust invariant failed")
		}
	}
	check(token, false)
	if err := f.v.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(token, true)
	check(f.token(t, CLIAudience), false)
	check(f.token(t, "netbranch-proxy-demo"), false)
	for field, value := range map[string]any{
		"mcp_stop_sha256": strings.Repeat("e", 64), "peer_sha256": strings.Repeat("a", 64),
		"iat": f.now.Add(-601 * time.Second).Unix(), "aud": []string{DashboardAudience}, "iss": "https://other.example",
	} {
		body := f.claims(DashboardAudience)
		body[field] = value
		check(f.signRaw(t, marshal(t, f.header()), marshal(t, body)), false)
	}
	f.sign, f.key = signer(t, "rotated")
	replacement := f.token(t, DashboardAudience)
	check(replacement, false)
	f.publish(publication(t, f.key), 2)
	if err := f.v.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(replacement, true)
	check(token, false)
	f.now = f.now.Add(301 * time.Second)
	check(replacement, false)
}
