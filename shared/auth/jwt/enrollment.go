// enrollment.go|shared/auth/jwt/enrollment.go|rev 3.0.0

package jwt

import (
	"regexp"
	"strconv"
)

var (
	pairedOrigin     = regexp.MustCompile(`^https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?::([1-9][0-9]{0,4}))?$`)
	resourceAudience = regexp.MustCompile(`^netbranch-proxy-[a-z][a-z0-9]{0,9}$`)
)

// ValidPairedIssuer checks the identifier shared by the deployment, signed
// feeds and clients. Never normalize it or use it as a discovery endpoint.
func ValidPairedIssuer(issuer string) bool {
	return len(issuer) <= 128 && validPairedOrigin(issuer, false)
}

// ValidPairedEndpoint requires an explicit port on a commissioned MCP origin.
func ValidPairedEndpoint(origin string) bool {
	return len(origin) <= 256 && validPairedOrigin(origin, true)
}

func validPairedOrigin(origin string, requirePort bool) bool {
	match := pairedOrigin.FindStringSubmatch(origin)
	if match == nil {
		return false
	}
	if match[1] == "" {
		return !requirePort
	}
	_, err := strconv.ParseUint(match[1], 10, 16)
	return err == nil
}

// ValidResourceAudience uses the same suffix as the dedicated reader unit.
func ValidResourceAudience(audience string) bool {
	return resourceAudience.MatchString(audience)
}
