// status.go|management/server/resourcegate/status.go|rev 2.1.0

package resourcegate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

// OwnerQuery contains only the original scope and the nonsecret, reduced
// request commitment recorded at reserve. It cannot initiate an approval.
type OwnerQuery struct {
	Deployment   string `json:"deployment_id"`
	Organization string `json:"org_id"`
	Resource     string `json:"resource_id"`
	Stream       string `json:"stream_id"`
	Operation    string `json:"operation_id"`
	Request      string `json:"request_sha256"`
}

type StatusRequest struct {
	OwnerQuery
	Protocol int    `json:"protocol"`
	Nonce    string `json:"nonce"`
}

type OwnerStatus struct {
	StatusRequest
	ID          string `json:"decision_id"`
	Revision    int64  `json:"revision"`
	Recorded    int64  `json:"recorded_ms"`
	Audit       string `json:"audit_sha256"`
	Disposition string `json:"disposition"`
	Issued      int64  `json:"issued_ms"`
	Expires     int64  `json:"expires_ms"`
}

type OwnerEvidence struct {
	OwnerStatus
	RequestDigest string `json:"query_sha256"`
	ReplyDigest   string `json:"reply_sha256"`
	Signature     string `json:"signature"`
	Signer        string `json:"signing_sha256"`
	Client        string `json:"client_sha256"`
}

func parseStatus(raw []byte, q StatusRequest, now int64) (OwnerStatus, error) {
	var s OwnerStatus
	if len(raw) > 4096 || transport.Decode(raw, &s) != nil || s.StatusRequest != q ||
		!deployment.ID(s.ID) || s.Revision <= 0 || s.Recorded <= 0 || s.Recorded > s.Issued || s.Issued > now ||
		now >= s.Expires || s.Expires-s.Issued > 5000 || !deployment.ValidHash(s.Audit) ||
		(s.Disposition != "approved" && s.Disposition != "denied") {
		return OwnerStatus{}, ErrDenied
	}
	return s, nil
}

// LookupOwner never returns a Decision. Even an approved historical outcome
// is ineligible for dispatch or protected content recovery.
func LookupOwner(ctx context.Context, c *transport.Client, scope OwnerQuery) (OwnerEvidence, error) {
	for _, id := range []string{scope.Deployment, scope.Organization, scope.Resource, scope.Stream, scope.Operation} {
		if !deployment.ID(id) {
			return OwnerEvidence{}, ErrDenied
		}
	}
	if c == nil || !deployment.ValidHash(scope.Request) {
		return OwnerEvidence{}, ErrDenied
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return OwnerEvidence{}, ErrDenied
	}
	q := StatusRequest{OwnerQuery: scope, Protocol: 2, Nonce: hex.EncodeToString(nonce[:])}
	b, err := json.Marshal(q)
	if err != nil {
		return OwnerEvidence{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	reply, evidence, err := c.PostEvidence(ctx, "/private/resource-status", b)
	if err != nil {
		return OwnerEvidence{}, ErrDenied
	}
	s, err := parseStatus(reply, q, time.Now().UnixMilli())
	if ctx.Err() != nil || err != nil {
		return OwnerEvidence{}, ErrDenied
	}
	return OwnerEvidence{OwnerStatus: s, RequestDigest: deployment.SHA(b), ReplyDigest: deployment.SHA(reply), Signature: evidence.Signature, Signer: evidence.SigningSHA256, Client: evidence.ClientSHA256}, nil
}
