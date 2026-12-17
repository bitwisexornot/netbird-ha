// policy.go|management/server/workload/policy.go|rev 4.2.0
// Package workload is the isolated private credential gateway. It has no JWT
// fallback and is deliberately not registered on the public HTTP or peer mux.
package workload

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
	"github.com/google/uuid"
)

const (
	domain        = "netbranch/credential/v1"
	protocol      = "WAVE-CREDENTIAL-MANAGEMENT/1"
	issuerPath    = "/private/credential"
	challengePath = "/private/challenge"
	statusPath    = "/private/status"
	audience      = "netbranch-cli"
)

var (
	errDenied = errors.New("private credential unavailable")
	raw       = base64.RawURLEncoding.Strict()
	dns       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

func digest(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
func dec(i int64) string     { return strconv.FormatInt(i, 10) }
func bytes64(s string, size int) []byte {
	b, e := raw.DecodeString(s)
	if e != nil || len(b) != size || raw.EncodeToString(b) != s || allZero(b) {
		return nil
	}
	return b
}
func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
func pin(s string) bool {
	b, e := hex.DecodeString(s)
	return len(s) == 64 && e == nil && !allZero(b) && hex.EncodeToString(b) == s
}
func unique(v ...string) bool {
	seen := map[string]bool{}
	for _, s := range v {
		if s == "" || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}
func id(s string) bool                   { u, e := uuid.Parse(s); return e == nil && u != uuid.Nil && u.String() == s }
func random() []byte                     { b := make([]byte, 32); rand.Read(b); return b }
func keyHash(k ed25519.PublicKey) string { b, _ := x509.MarshalPKIXPublicKey(k); return digest(b) }
func peerHash(b []byte) string {
	return digest(append([]byte("netbranch/resource-peer\x00"), b...))
}
func originOK(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || !dns.MatchString(u.Hostname()) || len(u.Hostname()) > 253 {
		return false
	}
	port, e := strconv.ParseUint(u.Port(), 10, 16)
	return e == nil && port > 0 && s == "https://"+u.Hostname()+":"+strconv.FormatUint(port, 10)
}

type rules struct {
	Gate     string
	Port     int
	Actions  []string
	Lifetime time.Duration
}

var families = map[string]rules{
	"machine": {"N1", 9546, []string{"machine_enroll", "machine_connect"}, 24 * time.Hour},
	"setup":   {"N2", 9547, []string{"setup_redeem"}, 15 * time.Minute},
	"pat":     {"N3", 9548, []string{"pat_access"}, time.Hour},
}

// Rights is a canonical local capability, never an inherited account role.
// PAT permits a single own-peer status read, setup permits no packet flow.
type Rights struct {
	Version     int      `json:"version"`
	Permissions []string `json:"permissions"`
	CIDRs       []string `json:"cidrs"`
	Services    []string `json:"services"`
	Ports       []int    `json:"ports"`
	Protocols   []string `json:"protocols"`
}

func ordered[T ~string | ~int](s []T) bool {
	return s != nil && len(s) <= 32 && slices.IsSorted(s) && len(slices.Compact(slices.Clone(s))) == len(s)
}
func (r Rights) valid(family string) bool {
	if r.Version != 1 || !ordered(r.Permissions) || !ordered(r.CIDRs) || !ordered(r.Services) || !ordered(r.Ports) || !ordered(r.Protocols) {
		return false
	}
	if family != "machine" {
		want := "setup.redeem"
		if family == "pat" {
			want = "peer.status.read"
		}
		return slices.Equal(r.Permissions, []string{want}) && len(r.CIDRs)+len(r.Services)+len(r.Ports)+len(r.Protocols) == 0
	}
	if !slices.Equal(r.Permissions, []string{"machine.connect"}) || len(r.CIDRs)*len(r.Services)*len(r.Ports)*len(r.Protocols) == 0 {
		return false
	}
	for _, v := range r.CIDRs {
		p, e := netip.ParsePrefix(v)
		if e != nil || p.Masked().String() != v || !p.Addr().IsPrivate() || p.Addr().Is4In6() || p.Bits() != p.Addr().BitLen() {
			return false
		}
	}
	for _, v := range r.Services {
		if !id(v) {
			return false
		}
	}
	for _, v := range r.Ports {
		if v < 1 || v > 65535 {
			return false
		}
	}
	for _, v := range r.Protocols {
		if v != "tcp" && v != "udp" {
			return false
		}
	}
	return true
}

type Grant struct {
	Family          string `json:"family"`
	ID              string `json:"id"`
	Subject         string `json:"subject"`
	SubjectRevision int64  `json:"subjectRevision"`
	Account         string `json:"account"`
	LocalAccount    string `json:"localAccount"`
	Target          string `json:"target"`
	LocalTarget     string `json:"localTarget"`
	Link            string `json:"link"`
	Revision        int64  `json:"revision"`
	Origin          string `json:"origin"`
	Method          string `json:"method"`
	Path            string `json:"path"`
	DeviceKey       string `json:"deviceKey"`
	DeviceLeaf      string `json:"deviceLeaf"`
	PeerKey         string `json:"peerKey"`
	VerifierBinding string `json:"verifierBinding"`
	Staged          int64  `json:"stagedMS"`
	Expires         int64  `json:"expiresMS"`
	LeaseCap        int64  `json:"leaseCapMS"`
	Rights          Rights `json:"rights"`
}

func (g Grant) device() ed25519.PublicKey { return bytes64(g.DeviceKey, 32) }
func (g Grant) peer() string {
	if g.PeerKey == "" {
		return ""
	}
	return peerHash(bytes64(g.PeerKey, 32))
}
func (g Grant) peerPublic() (*ecdh.PublicKey, error) {
	return ecdh.X25519().NewPublicKey(bytes64(g.PeerKey, 32))
}
func (g Grant) valid(now int64) bool {
	r, ok := families[g.Family]
	if !ok || !id(g.ID) || !id(g.Account) || !id(g.Subject) || !id(g.Target) || !unique(g.Target, g.Subject, g.ID, g.Account) ||
		g.Revision <= 0 || g.SubjectRevision <= 0 || !opaque(g.LocalAccount) || !originOK(g.Origin) || !pin(g.DeviceLeaf) ||
		g.device() == nil || !pin(g.VerifierBinding) || g.Staged <= 0 || g.Staged > now || g.Expires <= now || g.Expires-g.Staged > r.Lifetime.Milliseconds() ||
		!g.Rights.valid(g.Family) {
		return false
	}
	if g.Family == "pat" {
		return g.Method == "GET" && g.Path == "/private/peer-status/"+g.Target && opaque(g.LocalTarget) && g.LeaseCap == 0 && g.Link == "" && g.PeerKey == ""
	}
	if g.Method != "POST" || g.LocalTarget != "" || g.PeerKey == g.DeviceKey || g.Link == g.ID || g.Link != "" && !id(g.Link) {
		return false
	}
	peer, err := g.peerPublic()
	if err != nil || peer.Bytes()[31]&128 != 0 {
		return false
	}
	// Reject low-order X25519 points before provisioning an unusable grant.
	key, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err = key.ECDH(peer); err != nil {
		return false
	}
	if g.Family == "machine" {
		return g.Path == "/private/machine" && g.LeaseCap > 0 && g.LeaseCap <= 5000
	}
	return g.Path == "/private/setup" && g.LeaseCap == 0 && g.Link != ""
}
func opaque(v string) bool {
	return v != "" && len(v) <= 128 && strings.IndexFunc(v, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

type Binding struct {
	Deployment string `json:"deployment"`
	Org        string `json:"org"`
	Issuer     string `json:"issuer"`
	Stream     string `json:"stream"`
	Epoch      int64  `json:"epoch"`
}

func (b Binding) valid() bool {
	return id(b.Deployment) && id(b.Org) && id(b.Stream) && unique(b.Deployment, b.Org, b.Stream) && b.Epoch > 0 && nbjwt.ValidPairedIssuer(b.Issuer)
}
func (g Grant) commitments(b Binding) (proof, scope string) {
	return g.commitmentFields(b, keyHash(g.device()), g.peer(), rightsDigest(g))
}
func (g Grant) commitmentFields(b Binding, device, peer, rights string) (string, string) {
	policy := transport.Hash(domain, "policy", g.Origin, g.Method, g.Path, g.Target, device, peer, g.Link, dec(g.Expires), dec(g.LeaseCap), rights)
	return transport.Hash(domain, "proof", g.Family, g.ID, g.VerifierBinding), transport.Hash(domain, "scope", b.Deployment, b.Org, b.Issuer, b.Stream, dec(b.Epoch), g.Family, g.ID, dec(g.Revision), g.Subject, g.Account, policy)
}
func (g Grant) intent(b Binding, op Operation) string {
	proof, scope := g.commitments(b)
	// No request in this profile accepts a business payload.
	request := transport.Hash(domain, "request", g.Method, g.Path, g.Target, dec(g.Revision), op.Action, "0", digest(nil))
	return intentDigest(scope, proof, op, request)
}
func intentDigest(scope, proof string, op Operation, request string) string {
	return transport.Hash(domain, "intent", scope, proof, op.Action, op.ID, op.Nonce, request)
}
