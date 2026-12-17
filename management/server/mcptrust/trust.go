// trust.go|management/server/mcptrust/trust.go|rev 4.2.0

// Package mcptrust authenticates one explicitly commissioned MCP client.
// Issuer assertions have no meaning outside the dedicated mTLS listener.
package mcptrust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
)

const audience = "netbranch-mcp"

var (
	errDenied = errors.New("MCP authorization unavailable")
	id        = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	tool      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	digest    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type config struct {
	StateWriterUID uint32   `json:"stateWriterUID,omitempty"`
	Version        int      `json:"version"`
	Issuer         string   `json:"issuer"`
	Tenant         string   `json:"tenant"`
	Subject        string   `json:"subject"`
	Deployment     string   `json:"deployment"`
	Epoch          int64    `json:"epoch"`
	Origin         string   `json:"origin"`
	Client         string   `json:"client"`
	AccountID      string   `json:"accountID"`
	UserID         string   `json:"userID"`
	RootKey        string   `json:"rootKey"`
	ProfileSHA256  string   `json:"profileSHA256"`
	Mode           int      `json:"mode"`
	Tools          []string `json:"tools"`
	ProfileFile    string   `json:"profileFile"`
	StateFile      string   `json:"stateFile"`
	LedgerDir      string   `json:"ledgerDir"`
}

// Signed wire structs are in lexical field order. Re-encoding detects
// duplicate or unknown fields, noncanonical integers and alternate escapes.
type profile struct {
	Aud        string   `json:"aud"`
	Catalog    string   `json:"catalog"`
	Client     string   `json:"client"`
	Deployment string   `json:"deployment"`
	Epoch      int64    `json:"epoch"`
	Exp        int64    `json:"exp"`
	Iat        int64    `json:"iat"`
	Issuer     string   `json:"issuer"`
	Key        string   `json:"key"`
	Leaf       string   `json:"leaf"`
	Mode       int      `json:"mode"`
	Origin     string   `json:"origin"`
	Path       string   `json:"path"`
	Policy     int64    `json:"policy"`
	Previous   string   `json:"previous"`
	Stream     string   `json:"stream"`
	Tenant     string   `json:"tenant"`
	Tools      []string `json:"tools"`
	V          int      `json:"v"`
}
type assertion struct {
	Aud     string   `json:"aud"`
	Client  string   `json:"client"`
	Epoch   int64    `json:"epoch"`
	Exp     int64    `json:"exp"`
	Grant   string   `json:"grant"`
	Iat     int64    `json:"iat"`
	Iss     string   `json:"iss"`
	JTI     string   `json:"jti"`
	Leaf    string   `json:"leaf"`
	Mode    int      `json:"mode"`
	Profile string   `json:"profile"`
	Session string   `json:"session"`
	Sub     string   `json:"sub"`
	Tenant  string   `json:"tenant"`
	Tools   []string `json:"tools"`
	V       int      `json:"v"`
}
type snapshot struct {
	Active  []string `json:"active"`
	Epoch   int64    `json:"epoch"`
	Exp     int64    `json:"exp"`
	Iat     int64    `json:"iat"`
	Profile string   `json:"profile"`
	Revoked []string `json:"revoked"`
	Seq     int64    `json:"seq"`
	Stream  string   `json:"stream"`
	V       int      `json:"v"`
}
type Verifier struct {
	mu  sync.Mutex
	c   config
	p   profile
	now func() time.Time
}
type Proof struct {
	StateDeadline                        func() time.Time
	AccountID, UserID, Subject, ClientID string
	IssuedAt, ExpiresAt                  time.Time
	Tools                                []string
	Mode                                 int
	Recheck                              func(context.Context, string) error
}
type Status struct {
	Mode                                                int
	Tools                                               []string
	Epoch, Sequence, IssuedAt, ExpiresAt, ProfileExpiry int64
	ProfileSHA256, Tenant, ClientID, AccountID          string
	Suspended                                           bool
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func uuid(v string) bool  { return uuidRE.MatchString(v) && v != "00000000-0000-0000-0000-000000000000" }
func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func check(data []byte, kind, key string, dst any) bool {
	encoded, sig, ok := strings.Cut(string(data), ".")
	pub, err := hex.DecodeString(key)
	if !ok || err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	b64 := base64.RawURLEncoding.Strict()
	b, e := b64.DecodeString(encoded)
	s, f := b64.DecodeString(sig)
	if e != nil || f != nil || b64.EncodeToString(b) != encoded || b64.EncodeToString(s) != sig || !ed25519.Verify(pub, append([]byte("netbranch/mcp/"+kind+"\x00"), b...), s) {
		return false
	}
	if json.Unmarshal(b, dst) != nil {
		return false
	}
	canonical, err := json.Marshal(dst)
	return err == nil && bytes.Equal(b, canonical)
}
func validTime(start, end, now, ttl int64) bool {
	return start > 0 && start <= now && now < end && end-start <= ttl
}
func sorted(xs []string, re *regexp.Regexp) bool {
	if xs == nil {
		return false
	}
	for i, x := range xs {
		if !re.MatchString(x) || (i > 0 && xs[i-1] >= x) {
			return false
		}
	}
	return true
}
func subset(xs, super []string) bool {
	for _, x := range xs {
		if _, ok := slices.BinarySearch(super, x); !ok {
			return false
		}
	}
	return true
}

// Check the scope at credential admission as well as during dispatch.
// An assertion can narrow its mode without inheriting its parent's powers.
func tools(mode int, xs []string) bool {
	if len(xs) == 0 || len(xs) > 64 || !sorted(xs, tool) {
		return false
	}
	for _, x := range xs {
		switch x {
		case "get_peer", "list_peers", "list_accessible_peers", "list_groups", "list_routes", "list_policies":
		case "get_cluster_health", "list_management_replicas", "get_issuer_sync_status", "get_withdrawal_status", "get_database_replication_status", "get_gateway_health", "get_placement_status", "get_resource_authorization_status", "list_expiring_certificates", "get_peer_lease_status", "get_pending_operations", "get_audit_status":
			if mode < 2 {
				return false
			}
		default:
			return false
		}
	}
	return true
}
func pin(x string) bool { return digest.MatchString(x) && x != strings.Repeat("0", 64) }
func Open(path, catalogSHA256 string) (*Verifier, error) {
	return openProfile(path, catalogSHA256, false)
}
func openProfile(path, catalogSHA256 string, offline bool) (*Verifier, error) {
	raw, e := read(path, 16384)
	var c config
	if e != nil || !strict(raw, &c) {
		return nil, errDenied
	}
	for _, i := range []string{c.Tenant, c.Subject, c.Deployment, c.Client, c.AccountID, c.UserID} {
		if !id.MatchString(i) {
			return nil, errDenied
		}
	}
	if c.Version != 1 || c.Epoch < 1 || !nbjwt.ValidPairedEndpoint(c.Origin) || !nbjwt.ValidPairedIssuer(c.Issuer) || !pin(c.RootKey) || !pin(catalogSHA256) || !uuid(c.Subject) || !tools(c.Mode, c.Tools) || c.Mode < 1 || c.Mode > 4 || (!offline && c.Mode > 2) || !absolute(c.LedgerDir) || !absolute(c.StateFile) {
		return nil, errDenied
	}
	b, e := read(c.ProfileFile, 16384)
	var p profile
	if e != nil || sum(b) != c.ProfileSHA256 || !check(b, "profile", c.RootKey, &p) {
		return nil, errDenied
	}
	if p.V != 1 || p.Aud != audience || p.Catalog != catalogSHA256 || p.Client != c.Client || p.Deployment != c.Deployment || p.Epoch != c.Epoch || p.Issuer != c.Issuer || p.Origin != c.Origin || p.Tenant != c.Tenant || p.Path != "/api/mcp" || p.Policy < 1 || p.Mode != c.Mode || !slices.Equal(p.Tools, c.Tools) || !uuid(p.Stream) || !uuid(p.Deployment) || p.Stream == p.Deployment || len(p.Issuer) > 128 || !digest.MatchString(p.Previous) || !pin(p.Leaf) || !pin(p.Key) || p.Key == c.RootKey || !validTime(p.Iat, p.Exp, time.Now().Unix(), 2592000) {
		return nil, errDenied
	}
	v := &Verifier{c: c, p: p, now: time.Now}
	if _, err := read(filepath.Join(c.LedgerDir, "floor"), 65536); err != nil {
		return nil, errDenied
	}
	return v, nil
}
func (v *Verifier) Authenticate(r *http.Request) (*Proof, error) {
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || sum(r.TLS.PeerCertificates[0].Raw) != v.p.Leaf || "https://"+r.Host != v.p.Origin || r.Method != "POST" || r.URL.RequestURI() != v.p.Path {
		return nil, errDenied
	}
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || !strings.HasPrefix(auth[0], "MCP ") || len(auth[0]) > 8196 {
		return nil, errDenied
	}
	data := []byte(auth[0][4:])
	var a assertion
	if !check(data, "assertion", v.p.Key, &a) || a.V != 1 || a.Profile != v.c.ProfileSHA256 || a.Aud != audience || a.Client != v.c.Client || a.Sub != v.c.Subject || a.Leaf != v.p.Leaf || a.Iss != v.c.Issuer || a.Tenant != v.c.Tenant || a.Epoch != v.c.Epoch || a.Mode < 1 || a.Mode > v.p.Mode || a.Mode > 2 || !tools(a.Mode, a.Tools) || !subset(a.Tools, v.p.Tools) || !uuid(a.JTI) || !uuid(a.Grant) || !uuid(a.Session) || a.Iat < v.p.Iat || a.Exp > v.p.Exp || !validTime(a.Iat, a.Exp, v.now().Unix(), 120) {
		return nil, errDenied
	}
	// Handshake validation is a point-in-time result. Bound every disclosure
	// to one complete verified chain, including its issuing certificates.
	// A later heartbeat cannot extend either the assertion or this identity.
	now := v.now()
	var validFrom, validUntil int64
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 0 || !chain[0].Equal(r.TLS.PeerCertificates[0]) || chain[0].IsCA {
			continue
		}
		from, end := chain[0].NotBefore.Unix(), chain[0].NotAfter.Unix()
		for _, cert := range chain[1:] {
			from = max(from, cert.NotBefore.Unix())
			end = min(end, cert.NotAfter.Unix())
		}
		if from <= now.Unix() && now.Unix() < end {
			validFrom, validUntil = from, end
			break
		}
	}
	if validUntil == 0 {
		return nil, errDenied
	}
	hash := sum(data)
	// A response already in flight never acquires time from a later heartbeat.
	var until atomic.Int64
	until.Store(min(a.Exp, validUntil))
	recheck := func(ctx context.Context, name string) error {
		if ctx.Err() != nil || (name != "" && !slices.Contains(a.Tools, name)) {
			return errDenied
		}
		s, e := v.current()
		if e != nil || v.now().Unix() < max(a.Iat, validFrom) || s.Iat < a.Iat || !slices.Contains(s.Active, hash) || ctx.Err() != nil || v.now().Unix() >= until.Load() {
			return errDenied
		}
		for {
			old := until.Load()
			if old <= s.Exp || until.CompareAndSwap(old, s.Exp) {
				break
			}
		}
		if v.now().Unix() >= until.Load() {
			return errDenied
		}
		return nil
	}
	if err := recheck(r.Context(), ""); err != nil {
		return nil, err
	}
	return &Proof{UserID: v.c.UserID, AccountID: v.c.AccountID, Subject: a.Sub, ClientID: a.Client, Mode: a.Mode, Tools: slices.Clone(a.Tools), IssuedAt: time.Unix(a.Iat, 0), ExpiresAt: time.Unix(a.Exp, 0), Recheck: recheck, StateDeadline: func() time.Time { return time.Unix(until.Load(), 0) }}, nil
}

// Binding returns the immutable deployment scope independently of live grants.
func (v *Verifier) Binding() (issuer, tenant, deploymentID, profileSHA256 string, epoch int64, allowed []string) {
	return v.c.Issuer, v.c.Tenant, v.c.Deployment, v.c.ProfileSHA256, v.c.Epoch, slices.Clone(v.c.Tools)
}

func strict(raw []byte, target any) bool {
	if json.Unmarshal(raw, target) != nil {
		return false
	}
	var fields map[string]json.RawMessage
	enc, err := json.Marshal(target)
	if err != nil || json.Unmarshal(enc, &fields) != nil {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, e := d.Token(); e != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		key, err := d.Token()
		k, ok := key.(string)
		if err != nil || !ok || fields[k] == nil {
			return false
		}
		delete(fields, k)
		var val json.RawMessage
		if d.Decode(&val) != nil || string(val) == "null" {
			return false
		}
	}
	return len(fields) == 0
}
