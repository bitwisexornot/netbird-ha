// decision.go|management/server/resourcegate/decision.go|rev 2.1.0
package resourcegate

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	pb "github.com/bitwisexornot/netbranch/shared/management/proto"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Decision struct {
	Protocol       int    `json:"protocol"`
	ID             string `json:"decision_id"`
	Operation      string `json:"operation_id"`
	Allowed        bool   `json:"allowed"`
	Recovered      bool   `json:"recovered"`
	Expires        int64  `json:"expires_ms"`
	Revision       int64  `json:"revision"`
	PolicyRevision int64  `json:"policy_revision"`
	Evidence       string `json:"request_sha256"`
}

func (p Policy) request(i *pb.ResourceIntent, g *pb.ResourceProof, token string) ([]byte, error) {
	if !p.Integrated() || !p.Verify(i, g, time.Now().UnixMilli()) || len(token) == 0 || len(token) > 7168 || deployment.SHA([]byte(token)) != i.CompactSha256 {
		return nil, ErrDenied
	}
	fields := p.fields(i, g)
	fields["access_token"] = token
	fields["management_key"] = base64.RawURLEncoding.EncodeToString(p.PublicKey())
	fields["management_signature"] = base64.RawURLEncoding.EncodeToString(g.Signature)
	b, e := json.Marshal(fields)
	if e != nil || len(b) > 16384 {
		return nil, ErrDenied
	}
	return b, nil
}
func (p Policy) accept(reply []byte, i *pb.ResourceIntent, g *pb.ResourceProof) (Decision, error) {
	var d Decision
	now := time.Now().UnixMilli()
	if transport.Decode(reply, &d) != nil || d.Protocol != 1 || !deployment.ID(d.ID) || d.Operation != i.OperationId ||
		!d.Allowed || d.Recovered || d.Expires <= now || d.Expires > now+5000 || d.Revision != g.Revision || d.PolicyRevision != p.Revision ||
		!deployment.ValidHash(d.Evidence) || d.Evidence != p.ownerDigest(i, g) || !p.Verify(i, g, now) {
		return Decision{}, ErrDenied
	}
	// This commitment is independent of the authenticated wire digests.
	d.Expires = min(g.ExpiresMs, d.Expires)
	return d, nil
}

// Decide sends the resource credential only to the independently pinned
// decision service. Its client certificate must match this policy's leaf.
func (p Policy) Decide(ctx context.Context, client *transport.Client, i *pb.ResourceIntent, g *pb.ResourceProof, token string) (Decision, error) {
	if client == nil {
		return Decision{}, ErrDenied
	}
	b, e := p.request(i, g, token)
	if e != nil {
		return Decision{}, e
	}
	defer clear(b)
	reply, proof, e := client.PostEvidence(ctx, "/private/decide", b)
	if e != nil {
		return Decision{}, ErrDenied
	}
	defer clear(reply)
	d, err := p.accept(reply, i, g)
	if err != nil || len(reply) > 2048 {
		return Decision{}, ErrDenied
	}
	i.DecisionRequestSha256 = deployment.SHA(b)
	i.DecisionReply = append([]byte(nil), reply...)
	i.DecisionSignature = proof.Signature
	i.DecisionSha256 = d.Evidence
	if _, err := p.verifyDecision(i, g.Revision, d.Evidence, time.Now().UnixMilli()); err != nil {
		return Decision{}, ErrDenied
	}
	return d, nil
}

// ownerDigest reproduces PostgreSQL 17 jsonb text for this flat ASCII
// projection. Never apply this ordering to arbitrary JSON or signed wire bytes.
func (p Policy) ownerDigest(i *pb.ResourceIntent, g *pb.ResourceProof) string {
	if !p.Integrated() {
		return ""
	}
	attrs := p.fields(i, g)
	attrs["compact_sha256"] = i.CompactSha256
	attrs["management_key_sha256"] = deployment.SHA(p.PublicKey())
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		if len(keys[a]) == len(keys[b]) {
			return keys[a] < keys[b]
		}
		return len(keys[a]) < len(keys[b])
	})
	var buf strings.Builder
	buf.WriteString("wave-resource/v1:" + p.ClientLeaf + ":{")
	for n, k := range keys {
		if n > 0 {
			buf.WriteString(", ")
		}
		buf.WriteString(strconv.Quote(k) + ": ")
		switch x := attrs[k].(type) {
		case int64:
			buf.WriteString(dec(x))
		case string:
			for _, r := range x {
				if r < 33 || r > 126 {
					return ""
				}
			}
			buf.WriteString(strconv.Quote(x))
		default:
			return ""
		}
	}
	buf.WriteByte('}')
	return deployment.SHA([]byte(buf.String()))
}

func noDecision(i *pb.ResourceIntent) bool {
	return i.DecisionSha256 == "" && i.DecisionRequestSha256 == "" && len(i.DecisionReply) == 0 && i.DecisionSignature == ""
}

// Management checks the issuer's signature again. The stored reduced request
// binds the reply to this exact proof even though the bearer never reaches us.
func (p Policy) verifyDecision(i *pb.ResourceIntent, rev int64, commitment string, now int64) (Decision, error) {
	var d Decision
	key, err := hex.DecodeString(p.DecisionKey)
	if !p.Integrated() || err != nil || len(i.DecisionReply) > 2048 || len(i.DecisionReply) == 0 ||
		i.DecisionReply[len(i.DecisionReply)-1] != '\n' || !deployment.ValidHash(i.DecisionRequestSha256) ||
		!transport.VerifyDigests(key, "/private/decide", p.ClientLeaf, i.DecisionRequestSha256, deployment.SHA(i.DecisionReply), i.DecisionSignature) ||
		transport.Decode(i.DecisionReply, &d) != nil || d.Protocol != 1 || !deployment.ID(d.ID) || d.Operation != i.OperationId ||
		!d.Allowed || d.Recovered || d.Expires <= now || d.Expires > now+5000 || d.Revision != rev || d.PolicyRevision != p.Revision ||
		!deployment.ValidHash(commitment) || d.Evidence != commitment || i.DecisionSha256 != commitment {
		return Decision{}, ErrDenied
	}
	return d, nil
}
