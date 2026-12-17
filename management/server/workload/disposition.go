// disposition.go|management/server/workload/disposition.go|rev 4.2.0
package workload

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

const lookupPath = "/private/credential-status"

type lookupRequest struct {
	Protocol   int    `json:"protocol"`
	Deployment string `json:"deployment_id"`
	Org        string `json:"org_id"`
	Stream     string `json:"stream_id"`
	Credential string `json:"credential_id"`
	Operation  string `json:"operation_id"`
	Request    string `json:"request_sha256"`
	Nonce      string `json:"nonce"`
}

type ownerReceipt struct {
	lookupRequest
	ID          string `json:"decision_id"`
	Revision    int64  `json:"revision"`
	Recorded    int64  `json:"recorded_ms"`
	Audit       string `json:"audit_sha256"`
	Disposition string `json:"disposition"`
	Issued      int64  `json:"issued_ms"`
	Expires     int64  `json:"expires_ms"`
}

// reconcile appends the independent owner's historical disposition only.
// Neither an approved lookup nor a later retry can execute the reserved
// operation, reopen the credential, extend an epoch or disclose PAT data.
func (s *Gateway) reconcile(ctx context.Context, r Result) error {
	g, b := s.cfg.Grant, s.binding
	var reqHash string
	var done bool
	err := s.db.QueryRowContext(ctx, `SELECT o.request_hash,EXISTS(SELECT FROM credential_v2.dispositions d WHERE d.operation=o.operation)
 FROM credential_v2.operations o JOIN credential_v2.submissions x USING(operation,credential)
 WHERE o.operation=$1 AND o.credential=$2 AND o.revision=$3 AND o.action=$4 AND x.client_sha256=$5`,
		r.Operation, g.ID, g.Revision, r.Action, s.signer.Leaf).Scan(&reqHash, &done)
	if err != nil || !pin(reqHash) {
		return errDenied
	}
	if done {
		return nil
	}
	req := lookupRequest{2, b.Deployment, b.Org, b.Stream, g.ID, r.Operation, reqHash, hex.EncodeToString(random())}
	raw, err := json.Marshal(req)
	if err != nil {
		return errDenied
	}
	raw = append(raw, '\n')
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	body, ev, err := s.remote.PostEvidence(ctx, lookupPath, raw)
	var d ownerReceipt
	if err != nil || len(body) > 4096 || ev.ClientSHA256 != s.signer.Leaf || len(ev.Signature) != 86 || !pin(ev.SigningSHA256) ||
		transport.Decode(body, &d) != nil || d.lookupRequest != req || !id(d.ID) || d.Revision != g.Revision || !pin(d.Audit) ||
		(d.Disposition != "approved" && d.Disposition != "denied") || d.Recorded <= 0 || d.Recorded > d.Issued ||
		d.Expires <= d.Issued || d.Expires-d.Issued > 5000 || !s.current() {
		return errDenied
	}
	now := time.Now()
	if !withinDeadline(ctx, now) || d.Issued > now.UnixMilli() || d.Expires <= now.UnixMilli() ||
		now.Sub(start) >= time.Duration(d.Expires-d.Issued)*time.Millisecond {
		return errDenied
	}
	return s.tx(ctx, func(t *sql.Tx) error {
		if !one(t.ExecContext(ctx, `INSERT INTO credential_v2.dispositions(operation,credential,decision,disposition,audit_sha256,recorded_ms,lookup_wire,reply_wire,signer_sha256,signature)
   SELECT operation,credential,$3,$4,$5,$6,$7,$8,$9,$10 FROM credential_v2.operations
   WHERE operation=$1 AND credential=$2 AND request_hash=$11 AND outcome IN ('pending','unconfirmed')
    AND clock_timestamp()<to_timestamp($12::double precision/1000) ON CONFLICT DO NOTHING`,
			r.Operation, g.ID, d.ID, d.Disposition, d.Audit, d.Recorded, raw, body, ev.SigningSHA256, ev.Signature, reqHash, d.Expires)) {
			return errDenied
		}
		return s.audit(ctx, t, r.Action, "owner_"+d.Disposition, r.Operation, d.ID)
	})
}
