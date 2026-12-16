// enrollment_test.go|shared/auth/jwt/enrollment_test.go|rev 3.0.0

package jwt

import (
	"strings"
	"testing"
)

func TestPairedIssuer(t *testing.T) {
	maximum := "https://" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 56)
	for _, name := range []string{maximum, "https://auth.example", "https://a1.b-c.example:1", "https://a.example:443", "https://a.example:65535"} {
		if !ValidPairedIssuer(name) {
			t.Errorf("refused issuer %q", name)
		}
	}
	for _, name := range []string{
		maximum + "b", "https://" + strings.Repeat("a", 64) + ".example", "http://id.example", "https://localhost",
		"https://auth.example/", "https://auth.example/path", "https://user@auth.example", "https://auth.example?",
		"https://auth.example#fragment", "https://auth.example\n", "https://AUTH.example", "https://auth.example.",
		"https://127.0.0.1", "https://[::1]", "https://-a.example", "https://a-.example", "https://a..example",
		"https://a.b", "https://a.b1", "https://a.example:", "https://a.example:0443", "https://a.example:0", "https://a.example:65536",
	} {
		if ValidPairedIssuer(name) {
			t.Errorf("accepted issuer %q", name)
		}
	}
}

func TestPairedEndpoint(t *testing.T) {
	maximum := "https://" + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("t", 52) + ":443"
	for _, endpoint := range []string{maximum, "https://state-a.example:1", "https://management.example:65535"} {
		if !ValidPairedEndpoint(endpoint) {
			t.Errorf("refused endpoint %q", endpoint)
		}
	}
	for _, endpoint := range []string{maximum + "0", "https://id.example", "https://localhost:443", "https://a.b:443",
		"https://127.0.0.1:443", "https://a.b1:443", "https://a.example:0", "https://a.example:0443",
		"https://a.example:65536", "https://a.example:443/", "https://A.example:443"} {
		if ValidPairedEndpoint(endpoint) {
			t.Errorf("accepted endpoint %q", endpoint)
		}
	}
}

func TestResourceAudience(t *testing.T) {
	for _, suffix := range []string{"a", "sales", "a123456789"} {
		if !ValidResourceAudience("netbranch-proxy-" + suffix) {
			t.Errorf("refused reader %q", suffix)
		}
	}
	for _, suffix := range []string{"", "0", "docs-", "a-b", "A", "a1234567890", "sales\n"} {
		if ValidResourceAudience("netbranch-proxy-" + suffix) {
			t.Errorf("accepted reader %q", suffix)
		}
	}
}
