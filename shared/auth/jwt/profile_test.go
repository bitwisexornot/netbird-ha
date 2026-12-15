// profile_test.go|shared/auth/jwt/profile_test.go|rev 1.0.0

package jwt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestProfileEnrollment(t *testing.T) {
	f := setup(t, 0)
	file := filepath.Join(t.TempDir(), "profile")
	j := string(marshal(t, f.profile))
	y, err := yaml.Marshal(f.profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{j, string(y)} {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		p, err := LoadProfile(file)
		if err != nil || p != f.profile {
			t.Fatalf("cannot load enrolled profile: %v", err)
		}
	}
	for _, data := range []string{
		j + "{}", `{"issuer":"extra",` + j[1:], `{"Issuer":"extra",` + j[1:], `{"legacy":true,` + j[1:],
		string(y) + "---\n{}\n", string(y) + "version: 1\n", string(y) + "oldIssuer: example\n",
	} {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadProfile(file); err == nil {
			t.Fatal("ambiguous profile accepted")
		}
	}
	for key, bad := range map[string]any{
		"issuer": "bad issuer", "jwksURL": f.profile.JWKSURL + "?query",
		"caFile": "relative", "tenant": "", "version": 2, "maxStaleSeconds": 301,
		"refreshSeconds": 300, "peerLeaseSeconds": 0, "clientOrigin": f.profile.DashboardOrigin,
	} {
		t.Run(key, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal([]byte(j), &m); err != nil {
				t.Fatal(err)
			}
			m[key] = bad
			if err := json.Unmarshal(marshal(t, m), new(Profile)); err == nil {
				t.Fatal("invalid profile accepted")
			}
		})
	}
}

func TestCanonicalOrigins(t *testing.T) {
	for _, u := range []string{"https://one.example", "https://one.example:8443", "https://[::1]", "https://127.0.0.1:9443"} {
		if !validOrigin(u) {
			t.Fatalf("refused canonical origin %s", u)
		}
	}
	for _, u := range []string{
		"http://bad.example", "https://BAD.example", "https://localhost/", "https://localhost:443",
		"https://localhost:0", "https://localhost:65536", "https://localhost:0443", "https://localhost:",
		"https://localhost.", "https://u@localhost", "https://localhost?", "https://localhost#",
		"https://localhost/session", "https://[::1%25zone]", "https://127.1", "https://" + strings.Repeat("x", 64),
	} {
		if validOrigin(u) {
			t.Fatalf("accepted noncanonical origin %s", u)
		}
	}
}

func TestDecodeConfigJSON(t *testing.T) {
	type server struct {
		Identity               Profile
		ManagementHAConfigFile string
		Items                  []struct{ Key string }
	}
	f := setup(t, 0)
	p := string(marshal(t, f.profile))
	good := `{"Identity":` + p + `,"ManagementHAConfigFile":"/private/ha","Items":[{"Key":"a"},{"Key":"b"}]}`
	var cfg server
	if err := DecodeConfigJSON(strings.NewReader(good), &cfg); err != nil || cfg.Identity != f.profile || len(cfg.Items) != 2 {
		t.Fatal("failed to load valid service profile")
	}
	for name, document := range map[string]string{
		"missing object":     "null",
		"trailing data":      good + "{}",
		"trailing garbage":   good + "!!",
		"truncated":          good[:len(good)-1],
		"identity twice":     `{"Identity":` + p + `,` + good[1:],
		"case alias":         `{"identity":` + p + `,` + good[1:],
		"escaped alias":      `{"\u0049dentity":` + p + `,` + good[1:],
		"HA file twice":      `{"ManagementHAConfigFile":"/a","managementHAConfigFile":"/b"}`,
		"nested key twice":   `{"Items":[{"Key":"a","key":"b"}]}`,
		"Unicode alias":      `{"Items":[{"Key":"a","\u212aey":"b"}]}`,
		"unknown outer key":  `{"Retired":true}`,
		"unknown nested key": `{"Items":[{"Password":"discarded"}]}`,
		"control in string":  `{"ManagementHAConfigFile":"\ud800"}`,
		"too large":          strings.Repeat(" ", 1<<20) + good,
		"too deep":           `{"Items":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + "}",
	} {
		t.Run(name, func(t *testing.T) {
			if err := DecodeConfigJSON(strings.NewReader(document), new(server)); err != ErrProfile {
				t.Fatal("ambiguous configuration accepted")
			}
		})
	}
}
