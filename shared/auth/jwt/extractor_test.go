// extractor_test.go|shared/auth/jwt/extractor_test.go|rev 4.0.0

package jwt

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func (f *fixture) claims(audience string) jwt.MapClaims {
	claims := jwt.MapClaims{
		"iss": issuer, "aud": audience, "sub": "f5e6344b-5e31-4a25-91fe-738127caa3d2",
		"iat": f.now.Unix(), "exp": f.now.Unix() + 900, "preferred_username": "tester",
		"groups": []string{"engineering"}, "jti": "108f50d5-4f98-4132-946a-78ca526b9d6c",
	}
	if audience == CLIAudience {
		claims["peer_sha256"] = strings.Repeat("c", 64)
	}
	return claims
}

func (f *fixture) header() map[string]any {
	return map[string]any{"typ": "JWT", "alg": "ES256", "kid": f.key["kid"]}
}

func (f *fixture) token(t *testing.T, audience string) string {
	t.Helper()
	return f.signRaw(t, marshal(t, f.header()), marshal(t, f.claims(audience)))
}

func (f *fixture) signRaw(t *testing.T, header, body []byte) string {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	input := encode(header) + "." + encode(body)
	sig, err := jwt.SigningMethodES256.Sign(input, f.sign)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + encode(sig)
}

func TestVerifiedRoutesAndLifetimes(t *testing.T) {
	f := setup(t, 0)
	for _, audience := range []string{CLIAudience, DashboardAudience} {
		for _, lifetime := range []int64{15, 900, 3600} {
			c := f.claims(audience)
			c["exp"] = f.now.Unix() + lifetime
			c["name"] = "Ada"
			c["email"] = "ada@example.org"
			if lifetime == 15 {
				c["groups"] = []string{}
			}
			raw := f.signRaw(t, marshal(t, f.header()), marshal(t, c))
			user, token, err := f.v.Verify(t.Context(), raw, audience)
			if err != nil {
				t.Fatal(err)
			}
			if token == nil || !token.Valid || user.Subject != c["sub"] || user.Issuer != issuer || user.TokenID != c["jti"] ||
				user.Audience != audience || user.PreferredName != "tester" || user.Name != "Ada" || user.Email != c["email"] ||
				user.IssuedAt.Unix() != f.now.Unix() || user.ExpiresAt.Unix() != f.now.Unix()+lifetime ||
				user.AccountId != "" || user.UserId != "" || user.Invited || user.IsPAT {
				t.Fatal("verified external identity or local authority mismatch")
			}
			if lifetime == 15 && len(user.Groups) != 0 || lifetime != 15 && strings.Join(user.Groups, ",") != "engineering" {
				t.Fatal("incorrect groups")
			}
			opposite := CLIAudience
			if audience == CLIAudience {
				opposite = DashboardAudience
			}
			f.verify(t, raw, opposite, ErrToken)
			f.verify(t, raw, "subscriber", ErrToken)
		}
	}
}

func TestRejectClaims(t *testing.T) {
	f := setup(t, 0)
	h := marshal(t, f.header())
	for field := range f.claims(CLIAudience) {
		t.Run("missing "+field, func(t *testing.T) {
			c := f.claims(CLIAudience)
			delete(c, field)
			f.verify(t, f.signRaw(t, h, marshal(t, c)), CLIAudience, ErrToken)
		})
	}
	now := f.now.Unix()
	for _, test := range []struct {
		name, key string
		value     any
	}{
		{"issuer", "iss", issuer + "/"},
		{"case mismatch", "aud", strings.ToUpper(CLIAudience)},
		{"array", "aud", []string{CLIAudience}},
		{"empty subject", "sub", ""},
		{"wrong subject", "sub", "tester"},
		{"uppercase", "sub", "F5E6344B-5E31-4A25-91FE-738127CAA3D2"},
		{"noncanonical ID", "jti", "108f50d54f984132946a78ca526b9d6c"},
		{"nil ID", "jti", "00000000-0000-0000-0000-000000000000"},
		{"integer ID", "jti", 1},
		{"group scalar", "groups", "engineering"},
		{"mixed group", "groups", []any{"valid", 1}},
		{"null groups", "groups", nil},
		{"empty group", "groups", []string{""}},
		{"duplicate group", "groups", []string{"a", "a"}},
		{"zero in group", "groups", []string{"a\x00"}},
		{"empty username", "preferred_username", ""},
		{"invalid username", "preferred_username", true},
		{"invalid name", "name", []string{"name"}},
		{"invalid email", "email", nil},
		{"foreign role", "roles", []string{"admin"}},
		{"local claim", "wt_account_id", "local"},
		{"foreign session", "sid", "test"},
		{"fractional", "exp", json.Number(fmt.Sprintf("%d.0", now+15))},
		{"overflow", "exp", json.Number("9223372036854775808")},
		{"exponent", "iat", json.Number("17e8")},
		{"string date", "iat", fmt.Sprint(now)},
		{"future", "iat", now + 1},
		{"expired", "exp", now},
		{"too short", "exp", now + 14},
		{"too long", "exp", now + 3601},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := f.claims(CLIAudience)
			c[test.key] = test.value
			f.verify(t, f.signRaw(t, h, marshal(t, c)), CLIAudience, ErrToken)
		})
	}
	var groups []string
	for i := range 65 {
		groups = append(groups, fmt.Sprint(i))
	}
	c := f.claims(CLIAudience)
	c["groups"] = groups[:64]
	f.verify(t, f.signRaw(t, h, marshal(t, c)), CLIAudience, nil)
	c["groups"] = groups
	f.verify(t, f.signRaw(t, h, marshal(t, c)), CLIAudience, ErrToken)
}

func TestRejectBeforeKeyFetch(t *testing.T) {
	f := setup(t, 0)
	body := marshal(t, f.claims(CLIAudience))
	for field, value := range map[string]any{
		"typ": "jwt", "alg": "HS256", "kid": strings.Repeat("a", 129),
		"crit": []string{}, "b64": true, "jwk": f.key, "jku": "https://invalid.example", "x5u": "https://invalid.example",
	} {
		t.Run(field, func(t *testing.T) {
			h := f.header()
			h[field] = value
			f.verify(t, f.signRaw(t, marshal(t, h), body), CLIAudience, ErrToken)
		})
	}
	h := marshal(t, f.header())
	raw := f.token(t, CLIAudience)
	for _, invalid := range []string{
		f.signRaw(t, []byte(`{"typ":"JWT","alg":"ES256","kid":"a","k\u0069d":"a"}`), body),
		f.signRaw(t, h, []byte(`{"aud":"other",`+string(body[1:]))),
		f.signRaw(t, h, append(body, '{', '}')),
		f.signRaw(t, h, []byte(`{"bad":"\ud800"}`)),
		f.signRaw(t, h, []byte{0xff}),
		raw + ".", raw + "=", raw + "\n", raw[:len(raw)-2], "Bearer " + raw, strings.Repeat("a", maxCompactBytes+1),
	} {
		f.verify(t, invalid, CLIAudience, ErrToken)
	}
	if f.hits.Load() != 0 {
		t.Fatal("invalid framing contacted JWKS")
	}
	other, _ := signer(t, "a")
	f.sign = other
	f.verify(t, f.token(t, CLIAudience), CLIAudience, ErrToken)
	if f.hits.Load() != 1 {
		t.Fatal("bad signature forced extra key fetch")
	}
}

func TestScopedStopCommitment(t *testing.T) {
	f := setup(t, 0)
	good := strings.Repeat("a", 64)
	for _, aud := range []string{DashboardAudience, CLIAudience} {
		for _, val := range []any{good, strings.ToUpper(good), strings.Repeat("0", 64), "", "not-a-digest", nil, []string{good}} {
			c := f.claims(aud)
			c["mcp_stop_sha256"] = val
			raw := f.signRaw(t, marshal(t, f.header()), marshal(t, c))
			u, _, err := f.v.Verify(t.Context(), raw, aud)
			allow := aud == DashboardAudience && val == good
			if (err == nil) != allow || allow && u.MCPStopSHA256 != good {
				t.Fatal("incorrect emergency approval scope")
			}
		}
	}
}

func TestPeerDigestScope(t *testing.T) {
	f := setup(t, 0)
	valid := strings.Repeat("b", 64)
	for _, aud := range []string{CLIAudience, DashboardAudience} {
		for _, bad := range []any{valid, strings.ToUpper(valid), strings.Repeat("0", 64), strings.Repeat("g", 64), nil, "", []string{valid}} {
			c := f.claims(aud)
			c["peer_sha256"] = bad
			raw := f.signRaw(t, marshal(t, f.header()), marshal(t, c))
			got, _, err := f.v.Verify(t.Context(), raw, aud)
			want := aud == CLIAudience && bad == valid
			if (err == nil) != want || want && got.PeerSHA256 != valid {
				t.Fatal("incorrect peer digest scope")
			}
		}
	}
	for _, invalid := range []string{"", strings.Repeat("A", 43) + "=", strings.Repeat("A", 42) + "B=", "/"} {
		if _, err := PeerSHA256(invalid); err == nil {
			t.Fatal("invalid public key accepted")
		}
	}
}
