// cancellation.go|management/server/workload/cancellation.go|rev 4.2.0
package workload

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

const checkPath = "/private/credential-check"

type checkRequest struct {
	lookupRequest
	Intent string `json:"intent_sha256"`
	Epoch  int64  `json:"epoch"`
}
type snapshot struct {
	checkRequest
	Decision string `json:"decision_id"`
	Revision int64  `json:"revision"`
	Sequence int64  `json:"sequence"`
	Active   *bool  `json:"active"`
	Terminal *bool  `json:"terminal"`
	Issued   int64  `json:"issued_ms"`
	Expires  int64  `json:"expires_ms"`
}

func (d snapshot) matches(req checkRequest, decision string, revision int64) bool {
	return d.checkRequest == req && d.Decision == decision && id(decision) && d.Revision == revision && d.Sequence > 0 &&
		d.Active != nil && d.Terminal != nil && !(*d.Active && *d.Terminal) && d.Issued > 0 && d.Expires > d.Issued && d.Expires-d.Issued <= 2000
}

// Each response is an authoritative snapshot of one credential. A delayed
// terminal reply is persisted even after the positive budget has elapsed.
func (s *Gateway) fresh(ctx context.Context, op, intent, request, decision string) (int64, error) {
	g, b := s.cfg.Grant, s.binding
	if !id(op) || !pin(intent) || !pin(request) || !id(decision) || !s.current() {
		return 0, errDenied
	}
	req := checkRequest{lookupRequest{2, b.Deployment, b.Org, b.Stream, g.ID, op, request, hex.EncodeToString(random())}, intent, b.Epoch}
	wire, e := json.Marshal(req)
	if e != nil {
		return 0, errDenied
	}
	wire = append(wire, '\n')
	start := time.Now()
	c, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	body, ev, e := s.remote.PostEvidence(c, checkPath, wire)
	var d snapshot
	if e != nil || len(body) > 4096 || ev.ClientSHA256 != s.signer.Leaf || len(ev.Signature) != 86 || !pin(ev.SigningSHA256) ||
		transport.Decode(body, &d) != nil || !d.matches(req, decision, g.Revision) {
		return 0, errDenied
	}
	// A failed effect or a canceled writer cannot undo a negative observation.
	persist, end := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer end()
	if !one(s.db.ExecContext(persist, `INSERT INTO credential_v2.checks
 (credential,operation,sequence,decision,request_hash,intent,active,terminal,issued_ms,expires_ms,wire,reply,signer,signature)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		g.ID, op, d.Sequence, d.Decision, request, intent, *d.Active, *d.Terminal, d.Issued, d.Expires, digest(wire), digest(body), ev.SigningSHA256, ev.Signature)) {
		return 0, errDenied
	}
	if !*d.Active || *d.Terminal || c.Err() != nil || !s.current() {
		return 0, errDenied
	}
	// Include the live owner, placement and approval checks in the same
	// monotonic interval as the signed credential check.
	now := time.Now()
	if !withinDeadline(c, now) || d.Issued > now.UnixMilli() || now.UnixMilli() >= d.Expires ||
		now.Sub(start) >= time.Duration(d.Expires-d.Issued)*time.Millisecond {
		return 0, errDenied
	}
	return min(d.Expires, start.UnixMilli()+d.Expires-d.Issued), nil
}

// Select the original intent from the committed record, never from the caller.
// Status is historical and cannot authorize a fresh effect.
func (s *Gateway) beforeWrite(ctx context.Context, r Result) (int64, error) {
	var intent, request, decision string
	if s.db.QueryRowContext(ctx, `SELECT commitment,request_hash,decision FROM credential_v2.operations
  WHERE operation=$1 AND credential=$2 AND action=$3 AND outcome='committed' AND until_utc=$4 AND until_utc>clock_timestamp()`,
		r.Operation, s.cfg.Grant.ID, r.Action, time.UnixMilli(r.Until)).Scan(&intent, &request, &decision) != nil {
		return 0, errDenied
	}
	return s.fresh(ctx, r.Operation, intent, request, decision)
}
