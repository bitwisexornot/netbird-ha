// policy.go|management/server/resourcegate/policy.go|rev 4.0.0

// Package resourcegate implements the one-request authorization protocol for
// enrolled private HTTP targets. It does not handle portal credentials.
package resourcegate

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
	pb "github.com/bitwisexornot/netbranch/shared/management/proto"
	"google.golang.org/protobuf/proto"
)

var (
	ErrDenied  = errors.New("resource authorization unavailable")
	pathForm   = regexp.MustCompile(`^/(?:[A-Za-z0-9_~-][A-Za-z0-9_~.-]*(?:/[A-Za-z0-9_~-][A-Za-z0-9_~.-]*)*)?$`)
	labelForm  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	ascii      = regexp.MustCompile(`^[!-~]{1,512}$`)
	deviceForm = regexp.MustCompile("^[a-zA-Z0-9_-]{1,15}$")
	overlay    = netip.MustParsePrefix("100.64.0.0/10")
	reserved   = netip.MustParsePrefix("10.240.0.0/20")
)

type Policy struct {
	ListenerAddress string   `json:"listenerAddress"`
	ListenerDevice  string   `json:"listenerDevice"`
	ListenerKey     string   `json:"listenerKey"`
	Mode            string   `json:"mode"`
	Account         string   `json:"account"`
	Service         string   `json:"service"`
	Cluster         string   `json:"cluster"`
	Proxy           string   `json:"proxy"`
	ProxyTokenID    string   `json:"proxyTokenID"`
	ClientLeaf      string   `json:"clientLeafSHA256"`
	ManagementKey   string   `json:"managementKeyHex"`
	DecisionKey     string   `json:"decisionKeyHex,omitempty"`
	ReceiptKey      string   `json:"applicationReceiptKeyHex,omitempty"`
	Origin          string   `json:"origin"`
	Deployment      string   `json:"deploymentID"`
	Org             string   `json:"orgID"`
	Resource        string   `json:"resourceID"`
	Stream          string   `json:"streamID"`
	Epoch           int64    `json:"epoch"`
	Issuer          string   `json:"issuer"`
	Audience        string   `json:"audience"`
	Revision        int64    `json:"policyRevision"`
	Until           int64    `json:"expiresMS"`
	BackendIP       string   `json:"backendIP"`
	BackendPrefixes []string `json:"backendPrefixes,omitempty"`
	BackendPlan     string   `json:"backendPlanSHA256,omitempty"`
	BackendPort     uint16   `json:"backendPort"`
	SAN             string   `json:"backendSAN"`
	Leaf            string   `json:"backendLeafSHA256"`
	Routes          []Route  `json:"routes"`
}
type Route struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

func (p Policy) Integrated() bool             { return p.Mode == "resource" }
func (p Policy) Authority() string            { return strings.TrimPrefix(p.Origin, "https://") }
func (p Policy) Domain() string               { return strings.Split(p.Authority(), ":")[0] }
func (p Policy) PublicKey() ed25519.PublicKey { b, _ := hex.DecodeString(p.ManagementKey); return b }
func (p Policy) Address() string              { return p.BackendIP + ":" + strconv.Itoa(int(p.BackendPort)) }
func (p Policy) Allows(method, path string) bool {
	for _, r := range p.Routes {
		if r.Method == method && r.Path == path {
			return true
		}
	}
	return false
}
func validDNS(s string) bool {
	labels := strings.Split(s, ".")
	if len(s) > 253 || len(labels) < 2 || len(labels[len(labels)-1]) == 0 || labels[len(labels)-1][0] < 'a' {
		return false
	}
	for _, part := range labels {
		if !labelForm.MatchString(part) {
			return false
		}
	}
	return true
}

// A signed plan may narrow routing authority. CIDRs remain canonical ASCII
// strings so the issuing service and the gateway hash exactly the same bytes.
func (p Policy) approvedAddress(ip netip.Addr) bool {
	if len(p.BackendPrefixes) == 0 {
		return !p.Integrated() && p.BackendPlan == "" && ip.IsPrivate() && !reserved.Contains(ip)
	}
	if len(p.BackendPrefixes) > 32 || deployment.SHA([]byte(strings.Join(p.BackendPrefixes, "\n")+"\n")) != p.BackendPlan {
		return false
	}
	prior := make([]netip.Prefix, 0, len(p.BackendPrefixes))
	matched := false
	for n, raw := range p.BackendPrefixes {
		next, e := netip.ParsePrefix(raw)
		if e != nil || !next.Addr().Is4() || next.Masked().String() != raw ||
			n > 0 && raw <= p.BackendPrefixes[n-1] || next.Overlaps(reserved) && next.Bits() < reserved.Bits() {
			return false
		}
		allowed := false
		for _, pool := range []netip.Prefix{overlay, netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")} {
			if pool.Contains(next.Addr()) && next.Bits() >= pool.Bits() {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
		for _, other := range prior {
			if next.Overlaps(other) {
				return false
			}
		}
		prior = append(prior, next)
		matched = matched || next.Contains(ip)
	}
	return matched
}

func (p Policy) Validate() error { return p.validateAt(time.Now().UnixMilli()) }
func (p Policy) validateAt(atMS int64) error {
	u, e := url.Parse(p.Origin)
	if e != nil || u.Scheme != "https" || u.User != nil || "https://"+u.Host != p.Origin || !validDNS(u.Hostname()) || strings.HasSuffix(p.Origin, ":") {
		return ErrDenied
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || n == 443 || strconv.FormatUint(n, 10) != port {
			return ErrDenied
		}
	}
	listener, e := netip.ParseAddrPort(p.ListenerAddress)
	if e != nil || !listener.Addr().Is4() || !overlay.Contains(listener.Addr()) || listener.Port() < 1024 || u.Port() != strconv.Itoa(int(listener.Port())) || !deviceForm.MatchString(p.ListenerDevice) {
		return ErrDenied
	}
	if _, e := PeerHash(p.ListenerKey); e != nil {
		return ErrDenied
	}
	a, e := netip.ParseAddr(p.BackendIP)
	if e != nil || !a.Is4() || a == listener.Addr() || !p.approvedAddress(a) || a.String() != p.BackendIP || p.BackendPort == 0 || !validDNS(p.SAN) || !validDNS(p.Cluster) {
		return ErrDenied
	}
	switch p.BackendIP {
	case "10.0.0.0", "10.255.255.255", "172.16.0.0", "172.31.255.255", "192.168.0.0", "192.168.255.255":
		return ErrDenied
	}
	for _, s := range []string{p.Proxy, p.ProxyTokenID, p.Account, p.Service, p.Issuer} {
		if !ascii.MatchString(s) {
			return ErrDenied
		}
	}
	for _, id := range []string{p.Resource, p.Deployment, p.Org} {
		if !deployment.ID(id) {
			return ErrDenied
		}
	}
	if !deployment.ValidHash(p.ManagementKey) || !deployment.ValidHash(p.ClientLeaf) || !deployment.ValidHash(p.Leaf) || p.ClientLeaf == p.Leaf || p.ClientLeaf == deployment.SHA(p.PublicKey()) || p.Revision < 1 || p.Until <= atMS {
		return ErrDenied
	}
	if p.Integrated() {
		if !nbjwt.ValidPairedIssuer(p.Issuer) || !deployment.ValidHash(p.DecisionKey) || p.DecisionKey == p.ManagementKey || !nbjwt.ValidResourceAudience(p.Audience) || !deployment.ID(p.Stream) || p.Epoch < 1 {
			return ErrDenied
		}
	} else if p.DecisionKey != "" || p.Mode != "private" || p.Audience != "" || p.Stream != "" || p.Epoch != 0 {
		return ErrDenied
	}
	if p.ReceiptKey != "" && (!deployment.ValidHash(p.ReceiptKey) || p.ReceiptKey == p.ManagementKey || p.ReceiptKey == p.DecisionKey) {
		return ErrDenied
	}
	if len(p.Routes) == 0 || len(p.Routes) > 256 {
		return ErrDenied
	}
	routes := map[Route]bool{}
	for _, r := range p.Routes {
		switch r.Method {
		case "GET", "HEAD":
		case "POST", "PUT", "PATCH", "DELETE":
			if p.ReceiptKey == "" {
				return ErrDenied
			}
		default:
			return ErrDenied
		}
		if routes[r] || len(r.Path) > 1024 || !pathForm.MatchString(r.Path) || strings.Contains(r.Path, "./") || strings.HasSuffix(r.Path, ".") || r.Path == "/private" || r.Path == "/session" || strings.HasPrefix(r.Path, "/session/") || strings.HasPrefix(r.Path, "/private/") {
			return ErrDenied
		}
		routes[r] = true
	}
	return nil
}
func PeerHash(key string) (string, error) {
	b, e := base64.StdEncoding.Strict().DecodeString(key)
	if e != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != key || !deployment.ValidHash(hex.EncodeToString(b)) {
		return "", ErrDenied
	}
	return deployment.SHA(append([]byte("netbranch/resource-peer\x00"), b...)), nil
}

// Digest binds every reviewed setting in order, including the private
// backend IP, port, SAN, caller leaf, role, routes and expiration.
func (p Policy) Digest() string {
	b, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	return deployment.SHA(b)
}

func (p Policy) Matches(i *pb.ResourceIntent) bool {
	if i == nil || len(i.ProofSha256) > 64 || len(i.DecisionSha256) > 64 || len(i.DecisionRequestSha256) > 64 ||
		len(i.DecisionReply) > 2048 || len(i.DecisionSignature) > 86 || len(i.ApplicationReceipt) > 256 ||
		i.PolicySha256 != p.Digest() || !deployment.ID(i.OperationId) || i.Origin != p.Origin || i.Cluster != p.Cluster || i.AccountId != p.Account || i.ProxyId != p.Proxy || i.ServiceId != p.Service || i.ResourceId != p.Resource || i.PolicyRevision != p.Revision ||
		i.BackendLeafSha256 != p.Leaf || i.ClientLeafSha256 != p.ClientLeaf || p.Until <= time.Now().UnixMilli() || !p.Allows(i.Method, i.Path) || len(i.ProtoReflect().GetUnknown()) > 0 {
		return false
	}
	ip, err := netip.ParseAddr(i.TunnelIp)
	if err != nil || !overlay.Contains(ip) || ip.String() != i.TunnelIp || ip.Zone() != "" || ip.Is4In6() || ip.IsMulticast() || ip.IsUnspecified() || !deployment.ValidHash(i.PeerSha256) {
		return false
	}
	if i.BodyBytes < 0 || i.BodyBytes > 32768 || !deployment.ValidHash(i.BodySha256) || (i.BodyBytes == 0) != (i.BodySha256 == deployment.SHA(nil)) || ((i.Method == "HEAD" || i.Method == "GET") && i.BodyBytes != 0) {
		return false
	}
	if p.Integrated() {
		return deployment.ValidHash(i.CompactSha256) && deployment.ID(i.Subject)
	}
	return i.CompactSha256 == "" && i.Subject == ""
}

func intentDigest(i *pb.ResourceIntent) string {
	stable := proto.Clone(i).(*pb.ResourceIntent)
	stable.Phase = pb.ResourceIntent_RESERVE
	stable.ProofSha256 = ""
	stable.DecisionSha256 = ""
	stable.ObservedStatus = 0
	stable.DecisionRequestSha256 = ""
	stable.DecisionSignature = ""
	stable.DecisionReply = nil
	stable.ApplicationReceipt = ""
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(stable)
	if err != nil {
		return ""
	}
	return deployment.SHA(data)
}
func dec(v int64) string { return strconv.FormatInt(v, 10) }
func (p Policy) fields(i *pb.ResourceIntent, g *pb.ResourceProof) map[string]any {
	return map[string]any{"protocol": int64(1), "stream_id": p.Stream, "deployment_id": p.Deployment, "org_id": p.Org, "issuer": p.Issuer, "audience": p.Audience, "epoch": p.Epoch,
		"resource_id": p.Resource, "subject": i.Subject, "operation_id": i.OperationId, "revision": g.Revision, "policy_revision": p.Revision, "origin": p.Origin, "method": i.Method, "path": i.Path,
		"backend_ip": p.BackendIP, "backend_port": int64(p.BackendPort), "backend_san": p.SAN, "backend_leaf_sha256": p.Leaf,
		"body_bytes": int64(i.BodyBytes), "body_sha256": i.BodySha256, "peer_sha256": i.PeerSha256, "management_issued_ms": g.IssuedMs, "management_expires_ms": g.ExpiresMs,
		"management_cursor": g.Cursor, "management_digest": g.Digest}
}
func (p Policy) transcript(i *pb.ResourceIntent, g *pb.ResourceProof) []byte {
	if !p.Integrated() {
		return []byte("netbranch/private-target/2\n" + p.Deployment + "\n" + intentDigest(i) + "\n" + dec(g.IssuedMs) + "\n" + dec(g.ExpiresMs) + "\n")
	}
	attrs := p.fields(i, g)
	attrs["compact_sha256"] = i.CompactSha256
	attrs["management_key_sha256"] = deployment.SHA(p.PublicKey())
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("WAVE-RESOURCE-MANAGEMENT/1\n" + p.ClientLeaf + "\n")
	for _, k := range keys {
		b.WriteString(k + "=")
		switch v := attrs[k].(type) {
		case string:
			b.WriteString(v)
		case int64:
			b.WriteString(dec(v))
		}
		b.WriteByte('\n')
	}
	return []byte(b.String())
}
func (p Policy) Verify(i *pb.ResourceIntent, g *pb.ResourceProof, now int64) bool {
	if g == nil || !p.Matches(i) || g.OperationId != i.OperationId || g.IssuedMs <= 0 || g.IssuedMs > now || g.ExpiresMs <= now || g.ExpiresMs-g.IssuedMs > 5000 || g.ExpiresMs > p.Until || len(g.Signature) != 64 || deployment.SHA(g.Signature) != g.ProofSha256 {
		return false
	}
	if p.Integrated() && (g.Cursor <= 0 || g.Revision <= 0 || !deployment.ValidHash(g.Digest)) {
		return false
	}
	return len(p.PublicKey()) == 32 && ed25519.Verify(p.PublicKey(), p.transcript(i, g), g.Signature)
}

// ValidSet prevents two policies from silently sharing scope or key custody.
// Replica-specific credentials are deliberately omitted from sameResource.
func ValidSet(policies []Policy) bool { return validSetAt(policies, time.Now().UnixMilli()) }
func validSetAt(policies []Policy, atMS int64) bool {
	if len(policies) == 0 || len(policies) > 256 {
		return false
	}
	for n, p := range policies {
		if p.validateAt(atMS) != nil {
			return false
		}
		for _, q := range policies[:n] {
			sameProxy := p.Proxy == q.Proxy
			sameService := p.Resource == q.Resource
			if p.Deployment != q.Deployment || p.Org != q.Org || p.Issuer != q.Issuer ||
				p.ManagementKey == q.ManagementKey || p.ClientLeaf == q.ClientLeaf ||
				(p.ProxyTokenID == q.ProxyTokenID) != sameProxy ||
				(sameProxy && (sameService || p.Cluster != q.Cluster || p.Account != q.Account || p.ListenerKey != q.ListenerKey || p.ListenerAddress != q.ListenerAddress || p.ListenerDevice != q.ListenerDevice)) ||
				(!sameProxy && (p.ListenerKey == q.ListenerKey || p.ListenerAddress == q.ListenerAddress)) {
				return false
			}
			if sameService {
				if p.Account != q.Account || p.Cluster != q.Cluster || p.Service != q.Service || p.Mode != q.Mode || p.Origin != q.Origin ||
					p.Address() != q.Address() || p.BackendPlan != q.BackendPlan || !slices.Equal(p.BackendPrefixes, q.BackendPrefixes) || p.Leaf != q.Leaf || p.SAN != q.SAN || p.ReceiptKey != q.ReceiptKey ||
					p.Audience != q.Audience || p.Stream != q.Stream || p.Epoch != q.Epoch || p.Revision != q.Revision ||
					!slices.Equal(p.Routes, q.Routes) {
					return false
				}
			} else if p.Service == q.Service || p.Domain() == q.Domain() || p.Address() == q.Address() || p.Leaf == q.Leaf ||
				(p.ReceiptKey != "" && p.ReceiptKey == q.ReceiptKey) ||
				(p.Integrated() && (p.Audience == q.Audience || p.Stream == q.Stream || p.DecisionKey == q.DecisionKey)) {
				return false
			}
			if p.ManagementKey == q.DecisionKey || q.ManagementKey == p.DecisionKey ||
				p.ManagementKey == q.ReceiptKey || q.ManagementKey == p.ReceiptKey ||
				(p.DecisionKey != "" && p.DecisionKey == q.ReceiptKey) || (q.DecisionKey != "" && q.DecisionKey == p.ReceiptKey) ||
				p.ClientLeaf == q.Leaf || q.ClientLeaf == p.Leaf {
				return false
			}
		}
	}
	return true
}
