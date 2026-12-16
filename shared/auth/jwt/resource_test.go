// resource_test.go|shared/auth/jwt/resource_test.go|rev 2.0.0
package jwt

import "testing"

func TestResourceAudienceIsolation(t *testing.T) {
	f := setup(t, 0)
	const audience = "netbranch-proxy-sales"
	sign := func(aud string, seconds int64) string {
		claims := f.claims(aud)
		claims["exp"] = f.now.Unix() + seconds
		return f.signRaw(t, marshal(t, f.header()), marshal(t, claims))
	}
	raw := sign(audience, 120)
	u, e := f.v.VerifyResource(t.Context(), raw, audience)
	if e != nil || u.Audience != audience || u.Subject == "" || u.TokenID == "" || u.SigningKeyID != "a" {
		t.Fatalf("resource identity rejected: %v", e)
	}
	f.verify(t, raw, audience, ErrToken)
	f.verify(t, raw, CLIAudience, ErrToken)
	f.verify(t, raw, DashboardAudience, ErrToken)
	for _, other := range []string{CLIAudience, DashboardAudience, "netbranch-proxy-other", "netbranch-proxy-", "netbranch-proxy-UPPER"} {
		if _, e := f.v.VerifyResource(t.Context(), raw, other); e == nil {
			t.Fatalf("wrong resource: %s", other)
		}
		if _, e := f.v.VerifyResource(t.Context(), sign(other, 120), audience); e == nil {
			t.Fatalf("cross-audience: %s", other)
		}
	}
	for _, lifetime := range []int64{0, 121, 900} {
		if _, e := f.v.VerifyResource(t.Context(), sign(audience, lifetime), audience); e == nil {
			t.Fatalf("long or expired lifetime: %d", lifetime)
		}
	}
}
