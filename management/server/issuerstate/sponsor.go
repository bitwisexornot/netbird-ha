// sponsor.go|management/server/issuerstate/sponsor.go|rev 2.1.0
package issuerstate

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

// Sponsor is the offline-reviewed binding. A matching disclosure only grants
// eligibility for this one purpose. It can never satisfy CheckBearer.
type Sponsor struct {
	ID       string  `json:"credential_id"`
	Subject  string  `json:"subject"`
	Policy   string  `json:"policy_sha256"`
	Revision int64   `json:"credential_revision"`
	Peer     *string `json:"peer_sha256"`
}

func (c Config) validSponsors() bool {
	if len(c.Sponsors) > 3 || len(c.Sponsors) > 0 && (c.Scope.Audience != "netbranch-cli" || len(c.Scope.Issuer) > 128) {
		return false
	}
	for i, x := range c.Sponsors {
		if !validUUID(x.ID) || !validUUID(x.Subject) || x.ID == x.Subject || !transport.Digest(x.Policy) || x.Policy == Zero || x.Revision < 1 ||
			x.Peer != nil && (!transport.Digest(*x.Peer) || *x.Peer == Zero) {
			return false
		}
		for _, prev := range c.Sponsors[:i] {
			if x.ID == prev.ID || x.Policy == prev.Policy || (x.Peer != nil && *x.Peer == unbox(prev.Peer) && x.Subject != prev.Subject) {
				return false
			}
		}
	}
	return true
}

type sponsorRequest struct {
	ID     string `json:"credential_id"`
	Policy string `json:"policy_sha256"`
	Nonce  string `json:"nonce"`
}

type disclosure struct {
	Scope
	Sponsor
	Nonce              string `json:"nonce"`
	SubjectRevision    int64  `json:"subject_revision"`
	RetirementRevision int64  `json:"retirement_revision"`
	Active             bool   `json:"active"`
	Terminal           bool   `json:"terminal"`
	Issued             int64  `json:"issued_ms"`
	Expires            int64  `json:"expires_ms"`
	cursor
	Entitlement *Entitlement `json:"entitlement"`
}

func (v disclosure) valid(scope Scope, x Sponsor, nonce string, c cursor, margin int64) bool {
	now := nowMS()
	if v.Scope != scope || scope.Protocol != 2 || v.Nonce != nonce || v.ID != x.ID || v.Subject != x.Subject || v.Policy != x.Policy ||
		v.Revision != x.Revision || unbox(v.Peer) != unbox(x.Peer) || (v.Peer == nil) != (x.Peer == nil) ||
		v.SubjectRevision <= 0 || v.RetirementRevision < 0 ||
		v.Issued <= 0 || v.Issued > now || v.Expires <= now+margin || v.Expires-v.Issued > 15000 ||
		v.cursor != c || c.Cursor < 1 || c.Digest == Zero || !transport.Digest(c.Digest) {
		return false
	}
	if !v.Active {
		return v.Entitlement == nil
	}
	e := v.Entitlement
	return !v.Terminal && e != nil && e.Complete && e.Revision > 0 && e.Members != nil &&
		e.valid(scope, x.Subject, e.Revision, e.Digest)
}

// Independent evidence cannot advance the stream or extend its deadline.
func (w *worker) refreshSponsors(ctx context.Context, c cursor) error {
	for _, x := range w.cfg.Sponsors {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return ErrUnavailable
		}
		req := sponsorRequest{x.ID, x.Policy, hex.EncodeToString(b[:])}
		scope := w.scope
		scope.Protocol = 2
		raw, err := json.Marshal(struct {
			Scope
			Params sponsorRequest `json:"params"`
		}{scope, req})
		if err != nil {
			return ErrInvalid
		}
		raw = append(raw, '\n')
		start := time.Now()
		body, ev, err := w.client.PostEvidence(ctx, "/private/sponsor", raw)
		var d disclosure
		if err != nil || transport.Decode(body, &d) != nil || !d.valid(scope, x, req.Nonce, c, w.margin) ||
			time.Since(start) > time.Duration(d.Expires-d.Issued-w.margin)*time.Millisecond {
			if e := w.suspend(ctx, x.ID); e != nil {
				return e
			}
			continue
		}
		if err = w.install(ctx, d, transport.SHA256(raw), body, ev); err != nil {
			return err
		}
	}
	return nil
}

func (w *worker) suspend(ctx context.Context, id string) error {
	return w.transaction(ctx, func(t *sql.Tx) error {
		_, err := t.ExecContext(ctx, `UPDATE issuer_disclosure SET active=false WHERE credential=$1 AND active`, id)
		return err
	})
}

func (w *worker) install(ctx context.Context, d disclosure, request string, body []byte, ev transport.Evidence) error {
	var v, revision int64
	var digest string
	members := []byte("[]")
	if e := d.Entitlement; e != nil {
		v, revision, digest = e.Version, e.Revision, e.Digest
		var err error
		members, err = json.Marshal(e.Members)
		if err != nil {
			return ErrInvalid
		}
	}
	response := transport.SHA256(body)
	return w.transaction(ctx, func(t *sql.Tx) error {
		if _, err := t.ExecContext(ctx, `INSERT INTO issuer_evidence(stream_id,request_sha256,response_sha256,action,envelope,response_signature,signing_sha256,client_sha256)
  VALUES($1,$2,$3,'sponsor-v2',$4,$5,$6,$7)`, w.scope.StreamID, request, response, body, ev.Signature, ev.SigningSHA256, ev.ClientSHA256); err != nil {
			return err
		}
		res, err := t.ExecContext(ctx, `INSERT INTO issuer_disclosure AS old(credential,subject_revision,retirement_revision,
   entitlement_revision,entitlement_digest,head_cursor,head_digest,issued_ms,deadline,active,terminal,mapped_version,members,request_sha256,response_sha256)
   SELECT $1,$2,$3,$4,$5,$6,$7,$8,to_timestamp($9::double precision/1000),$10,$11,$12,$13,$14,$15
   FROM issuer_scope s JOIN issuer_sponsors x USING(stream_id)
   WHERE x.stream_id=$16 AND x.credential=$1 AND x.subject=$17 AND x.policy_sha256=$18 AND x.credential_revision=$19
   AND x.peer_sha256 IS NOT DISTINCT FROM $20 AND s.cursor=$6 AND s.digest=$7 AND s.cursor=s.acknowledged AND s.head_cursor=s.cursor
   AND s.head_digest=s.digest AND extract(epoch FROM clock_timestamp())*1000<$9::double precision
   ON CONFLICT(credential) DO UPDATE SET subject_revision=excluded.subject_revision,
    retirement_revision=excluded.retirement_revision,
    entitlement_revision=greatest(old.entitlement_revision,excluded.entitlement_revision),
    entitlement_digest=CASE WHEN excluded.active THEN excluded.entitlement_digest ELSE old.entitlement_digest END,
    head_cursor=excluded.head_cursor,head_digest=excluded.head_digest,issued_ms=excluded.issued_ms,deadline=excluded.deadline,
    active=excluded.active,terminal=excluded.terminal,mapped_version=excluded.mapped_version,members=excluded.members,
    request_sha256=excluded.request_sha256,response_sha256=excluded.response_sha256
    WHERE old.head_cursor<=excluded.head_cursor AND old.subject_revision<=excluded.subject_revision
    AND old.retirement_revision<=excluded.retirement_revision AND (NOT old.terminal OR excluded.terminal)
    AND old.issued_ms<=excluded.issued_ms AND (old.issued_ms<>excluded.issued_ms OR old.deadline>=excluded.deadline)
    AND (NOT excluded.active OR old.entitlement_revision<excluded.entitlement_revision OR
     (old.entitlement_revision=excluded.entitlement_revision AND old.entitlement_digest=excluded.entitlement_digest))`,
			d.ID, d.SubjectRevision, d.RetirementRevision, revision, digest, d.Cursor, d.Digest, d.Issued, d.Expires-w.margin,
			d.Active, d.Terminal, v, members, request, response, d.StreamID, d.Subject, d.Policy, d.Revision, d.Peer)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrGap
		}
		return nil
	})
}
