// browser_test.go|shared/auth/jwt/browser_test.go|rev 4.1.0
package jwt

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDashboardCandidateRejectsOtherCredentials(t *testing.T) {
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for _, tc := range []struct {
		name, aud, tail string
		age             int
		allow           bool
	}{
		{"active", DashboardAudience, "", 599, true},
		{"stale", DashboardAudience, "", 600, false},
		{"future", DashboardAudience, "", -1, false},
		{"cli", CLIAudience, "", 1, false},
		{"proxy", "netbranch-proxy-app", "", 1, false},
		{"stop", DashboardAudience, `,"mcp_stop_sha256":null`, 1, false},
		{"peer", DashboardAudience, `,"peer_sha256":"x"`, 1, false},
		{"duplicate", DashboardAudience, `,"aud":"netbranch-dashboard"`, 1, false},
	} {
		now := time.Unix(987654321, 0)
		body := fmt.Sprintf(`{"aud":%q,"iat":%d,"exp":%d%s}`, tc.aud, now.Unix()-int64(tc.age), now.Unix()+60, tc.tail)
		data := encode(`{"typ":"JWT","kid":"current","alg":"ES256"}`) + "." + encode(body) + "." + encode(strings.Repeat("x", 64))
		if DashboardCandidate(data, now) != tc.allow {
			t.Errorf("candidate %s", tc.name)
		}
	}
	for _, item := range []string{"", "setup-key", "pat", "invalid.parts.signature"} {
		if DashboardCandidate(item, time.Now()) {
			t.Error("accepted non-dashboard credential")
		}
	}
}
