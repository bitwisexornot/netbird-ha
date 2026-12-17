// decision.go|management/server/workload/decision.go|rev 4.2.0
package workload

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

type Head struct {
	Cursor  int64
	Digest  string
	Expires int64
}
type decision struct {
	evidence    transport.Evidence
	replySHA256 string
	Protocol    int    `json:"protocol"`
	ID          string `json:"decision_id"`
	Operation   string `json:"operation_id"`
	Allowed     *bool  `json:"allowed"`
	Recovered   *bool  `json:"recovered"`
	Expires     int64  `json:"expires_ms"`
	Request     string `json:"request_sha256"`
	Revision    int64  `json:"revision"`
}
type exchange interface {
	PostEvidence(context.Context, string, []byte) ([]byte, transport.Evidence, error)
}
type signedRequest struct {
	Wire     []byte
	Expected string
	Until    int64
}

func transcript(fields map[string]any, leaf string) []byte {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var s strings.Builder
	s.WriteString(protocol + "\n" + leaf + "\n")
	for _, k := range keys {
		fmt.Fprintf(&s, "%s=%v\n", k, fields[k])
	}
	return []byte(s.String())
}

// PostgreSQL jsonb sorts object field names by byte length then bytes. The
// owner commits to its verified request (public key fingerprint substituted),
// distinct from the detached signature over HTTP request and response bytes.
// This encoder is only for the closed ASCII string/positive integer schema.
func receiptDigest(fields map[string]any, leaf string) string {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) < len(keys[j])
		}
		return keys[i] < keys[j]
	})
	var s strings.Builder
	fmt.Fprintf(&s, `["credential/v1", "%s", {`, leaf)
	for i, k := range keys {
		if i != 0 {
			s.WriteString(", ")
		}
		fmt.Fprintf(&s, "%q: ", k)
		switch v := fields[k].(type) {
		case int64, int:
			fmt.Fprint(&s, v)
		case string:
			fmt.Fprintf(&s, "%q", v)
		default:
			return ""
		}
	}
	s.WriteString("}]")
	return digest([]byte(s.String()))
}

type signer struct {
	Key                 ed25519.PrivateKey
	Leaf                string
	ProofMS, DecisionMS int64
}

func (s signer) prepare(b Binding, g Grant, op Operation, h Head, now int64) (signedRequest, error) {
	if !b.valid() || !g.valid(now) || !op.valid(g, now) || len(s.Key) != 64 || s.ProofMS <= 0 || s.ProofMS > 5000 || s.DecisionMS <= 0 || s.DecisionMS > 5000 || h.Cursor <= 0 {
		return signedRequest{}, errDenied
	}
	pub := s.Key.Public().(ed25519.PublicKey)
	key := digest(pub)
	proof, scope := g.commitments(b)
	intent := g.intent(b, op)
	values := []string{h.Digest, s.Leaf, key, scope, proof, intent}
	if !unique(values...) {
		return signedRequest{}, errDenied
	}
	for _, p := range values {
		if !pin(p) {
			return signedRequest{}, errDenied
		}
	}
	until := min(now+s.ProofMS, now+s.DecisionMS, h.Expires, g.Expires, op.Expires)
	if until-now < 250 || until-now > 5000 {
		return signedRequest{}, errDenied
	}
	fields := map[string]any{
		"protocol": 1, "deployment_id": b.Deployment, "org_id": b.Org, "stream_id": b.Stream, "issuer": b.Issuer,
		"audience": audience, "epoch": b.Epoch, "credential_type": g.Family, "credential_id": g.ID, "subject": g.Subject,
		"operation_id": op.ID, "revision": g.Revision, "action": op.Action, "proof_sha256": proof, "scope_sha256": scope,
		"intent_sha256": intent, "management_cursor": h.Cursor, "management_digest": h.Digest, "management_key_sha256": key,
		"management_issued_ms": now, "management_expires_ms": until,
	}
	attestation := ed25519.Sign(s.Key, transcript(fields, s.Leaf))
	expect := receiptDigest(fields, s.Leaf)
	delete(fields, "management_key_sha256")
	fields["management_key"] = raw.EncodeToString(pub)
	fields["management_signature"] = raw.EncodeToString(attestation)
	wire, err := json.Marshal(fields)
	if err != nil || len(wire) > 4096 || !pin(expect) {
		return signedRequest{}, errDenied
	}
	return signedRequest{wire, expect, until}, nil
}
func (req signedRequest) verify(body []byte, g Grant, op Operation, now int64) (decision, error) {
	var d decision
	if transport.Decode(body, &d) != nil || d.Protocol != 1 || !id(d.ID) || d.Operation != op.ID || d.Revision != g.Revision ||
		d.Request != req.Expected || d.Expires <= now || d.Expires > req.Until || d.Allowed == nil || d.Recovered == nil || !*d.Allowed || *d.Recovered {
		return decision{}, errDenied
	}
	return d, nil
}

// Context cancellation is scheduled independently of the goroutine that
// decodes an already buffered response. Check the absolute bound as well.
func withinDeadline(ctx context.Context, now time.Time) bool {
	end, ok := ctx.Deadline()
	return ctx.Err() == nil && (!ok || now.Before(end))
}

func (req signedRequest) send(ctx context.Context, x exchange, g Grant, op Operation) (decision, error) {
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(req.Until))
	defer cancel()
	body, evidence, e := x.PostEvidence(ctx, issuerPath, req.Wire)
	if e != nil || ctx.Err() != nil {
		return decision{}, errDenied
	}
	if len(body) > 4096 || len(evidence.Signature) != 86 || !pin(evidence.SigningSHA256) || !pin(evidence.ClientSHA256) {
		return decision{}, errDenied
	}
	d, e := req.verify(body, g, op, time.Now().UnixMilli())
	if e != nil {
		return decision{}, errDenied
	}
	d.evidence = evidence
	d.replySHA256 = digest(body)
	now := time.Now()
	if now.UnixMilli() >= d.Expires || !withinDeadline(ctx, now) {
		return decision{}, errDenied
	}
	return d, nil
}
