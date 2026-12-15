// decision.go|management/server/resourcegate/decision.go|rev 2.0.0
package resourcegate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/netbirdio/netbird/management/server/deployment"
	"github.com/netbirdio/netbird/management/server/issuerstate/transport"
	pb "github.com/netbirdio/netbird/shared/management/proto"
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
		!deployment.ValidHash(d.Evidence) || !p.Verify(i, g, now) {
		return Decision{}, ErrDenied
	}
	// The producer's durable evidence hash is opaque. Post authenticates the
	// digest of the original wire request independently before decoding.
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
	reply, e := client.Post(ctx, "/private/v1/decide", b)
	if e != nil {
		return Decision{}, ErrDenied
	}
	defer clear(reply)
	return p.accept(reply, i, g)
}
