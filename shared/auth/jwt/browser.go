// browser.go|shared/auth/jwt/browser.go|rev 4.1.0
package jwt

import (
	"strings"
	"time"
)

// DashboardCandidate is a rejection filter before sending a password or
// browser Login. It does not establish identity. Both recipients independently
// verify the signature, pinned issuer, expiry and authorization.
func DashboardCandidate(compact string, now time.Time) bool {
	if _, ok := inspectCompact(compact); !ok {
		return false
	}
	encoded := strings.SplitN(compact, ".", 3)[1]
	payload, ok := decodeSegment(encoded)
	if !ok {
		return false
	}
	claims, ok := strictObject(payload)
	if !ok || claims["aud"] != DashboardAudience {
		return false
	}
	_, stop := claims["mcp_stop_sha256"]
	_, cli := claims["peer_sha256"]
	expiry, validExpiry := seconds(claims["exp"])
	issued, validIssued := seconds(claims["iat"])
	return !stop && !cli && validExpiry && validIssued && issued <= now.Unix() && issued > now.Unix()-600 && expiry > now.Unix()
}
