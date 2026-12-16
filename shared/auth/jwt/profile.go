// profile.go|shared/auth/jwt/profile.go|rev 1.0.0

package jwt

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	DashboardAudience = "netbranch-dashboard"
	CLIAudience       = "netbranch-cli"

	jwksPath = "/.well-known/jwks.json"
)

var ErrProfile = errors.New("invalid or unavailable identity trust profile")

// Profile binds one tenant to a single issuer. The issuer is an opaque identifier.
// Only the enrolled URLs are ever contacted. Audiences are fixed by the caller's route.
type Profile struct {
	Version          int    `json:"version" yaml:"version" env:"-"`
	Issuer           string `json:"issuer" yaml:"issuer" env:"-"`
	JWKSURL          string `json:"jwksURL" yaml:"jwksURL" env:"-"`
	CAFile           string `json:"caFile" yaml:"caFile" env:"-"`
	DashboardOrigin  string `json:"dashboardOrigin" yaml:"dashboardOrigin" env:"-"`
	ClientOrigin     string `json:"clientOrigin" yaml:"clientOrigin" env:"-"`
	Tenant           string `json:"tenant" yaml:"tenant" env:"-"`
	RefreshSeconds   int    `json:"refreshSeconds" yaml:"refreshSeconds" env:"-"`
	MaxStaleSeconds  int    `json:"maxStaleSeconds" yaml:"maxStaleSeconds" env:"-"`
	PeerLeaseSeconds int    `json:"peerLeaseSeconds" yaml:"peerLeaseSeconds" env:"-"`
}

func (p Profile) Validate() error {
	if p.Version != 1 || !label(p.Issuer, 512) || !label(p.Tenant, 512) ||
		!filepath.IsAbs(p.CAFile) || filepath.Clean(p.CAFile) != p.CAFile ||
		strings.ContainsAny(p.CAFile, "\x00\r\n") || p.ClientOrigin == p.DashboardOrigin ||
		p.RefreshSeconds < 1 || p.RefreshSeconds >= p.MaxStaleSeconds || p.MaxStaleSeconds > 300 ||
		p.PeerLeaseSeconds < 15 || p.PeerLeaseSeconds > 3600 {
		return ErrProfile
	}
	origin, ok := strings.CutSuffix(p.JWKSURL, jwksPath)
	if !ok || !validOrigin(origin) || !validOrigin(p.ClientOrigin) || !validOrigin(p.DashboardOrigin) {
		return ErrProfile
	}
	return nil
}

func label(s string, limit int) bool {
	if len(s) == 0 || len(s) > limit {
		return false
	}
	for i := range s {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}

func validOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || origin != "https://"+u.Host {
		return false
	}
	host := u.Hostname()
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || addr.Is4In6() {
			return false
		}
		host = addr.String()
		if addr.Is6() {
			host = "[" + host + "]"
		}
	} else {
		if len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
			return false
		}
		for _, part := range strings.Split(host, ".") {
			if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
				return false
			}
			for _, c := range part {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return false
				}
			}
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || n == 443 || port[0] == '0' {
			return false
		}
		host += ":" + port
	}
	return host == u.Host
}

// LoadProfile reads an enrolled JSON or YAML file without discovery or overrides.
func LoadProfile(path string) (Profile, error) {
	data, err := readProtected(path, 32<<10, 0022)
	if err != nil {
		return Profile{}, ErrProfile
	}
	var p Profile
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		err = json.Unmarshal(data, &p)
	} else {
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		err = decoder.Decode(&p)
		if decoder.Decode(new(yaml.Node)) != io.EOF {
			return Profile{}, ErrProfile
		}
	}
	if err != nil || p.Validate() != nil {
		return Profile{}, ErrProfile
	}
	return p, nil
}

func (p *Profile) UnmarshalJSON(data []byte) error {
	obj, ok := strictObject(data)
	if !ok {
		return ErrProfile
	}
	for name := range obj {
		switch name {
		case "version", "issuer", "jwksURL", "caFile", "dashboardOrigin", "clientOrigin",
			"tenant", "refreshSeconds", "maxStaleSeconds", "peerLeaseSeconds":
		default:
			return ErrProfile
		}
	}
	type plain Profile
	var value plain
	if err := json.Unmarshal(data, &value); err != nil || Profile(value).Validate() != nil {
		return ErrProfile
	}
	*p = Profile(value)
	return nil
}

func (p *Profile) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode || node.Anchor != "" || len(node.Content) != 20 {
		return ErrProfile
	}
	m := make(map[string]any)
	for i := 0; i < len(node.Content); i += 2 {
		k, v := node.Content[i], node.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" || k.Anchor != "" ||
			v.Kind != yaml.ScalarNode || v.Anchor != "" ||
			(v.ShortTag() != "!!str" && v.ShortTag() != "!!int") {
			return ErrProfile
		}
		if _, exists := m[k.Value]; exists {
			return ErrProfile
		}
		var value any
		if v.Decode(&value) != nil {
			return ErrProfile
		}
		m[k.Value] = value
	}
	data, err := json.Marshal(m)
	if err != nil {
		return ErrProfile
	}
	return p.UnmarshalJSON(data)
}

// Read only bounded, regular, protected files. The enclosing directories must
// also be administrator controlled. Windows installations enforce this via ACLs.
func readProtected(path string, limit int64, forbidden os.FileMode) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrProfile
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Size() > limit || !safePermissions(before.Mode(), forbidden) {
		return nil, ErrProfile
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrProfile
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(before, current) || !safePermissions(current.Mode(), forbidden) {
		return nil, ErrProfile
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, ErrProfile
	}
	return b, nil
}
