// store.go|management/server/workload/store.go|rev 4.2.0
package workload

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

type Gateway struct {
	db                      *sql.DB
	binding                 Binding
	cfg                     duty
	signer                  signer
	remote                  exchange
	profileHash, packetHash string
	pepper, challengeKey    []byte
	validUntil              int64
	current                 func() bool
}

type Result struct {
	Operation string `json:"operation"`
	Action    string `json:"action"`
	Outcome   string `json:"outcome"`
	Until     int64  `json:"untilMS"`
	Target    string `json:"target"`
	Online    *bool  `json:"eligible,omitempty"`
}

func one(r sql.Result, e error) bool {
	if e != nil {
		return false
	}
	n, e := r.RowsAffected()
	return e == nil && n == 1
}
func (s *Gateway) tx(ctx context.Context, f func(*sql.Tx) error) error {
	t, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if e != nil {
		return errDenied
	}
	defer func() {
		if err := t.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			log.Print("credential transaction rollback unconfirmed")
		}
	}()
	// Point lookups repeat the same indexed joins for each grant. Reuse the
	// plan, never the rows. Scope these controls to this transaction only.
	if _, e = t.ExecContext(ctx, "SET LOCAL lock_timeout='400ms'; SET LOCAL jit=off; SET LOCAL plan_cache_mode=force_generic_plan"); e != nil {
		return errDenied
	}
	if e = f(t); e != nil {
		return errDenied
	}
	if t.Commit() != nil {
		return errDenied
	}
	return nil
}

// Import is a commissioning operation requiring an offline writer login.
// Duplicate or revoked grants never update an existing enrollment in place.
func (s *Gateway) Import(ctx context.Context) error {
	g, b := s.cfg.Grant, s.binding
	proof, scope := g.commitments(b)
	return s.tx(ctx, func(t *sql.Tx) error {
		var ok bool
		if e := t.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM public.authority_bindings b
   JOIN public.authority_deployment d ON d.id WHERE b.subject=$1 AND b.account_id=$2 AND NOT b.disabled AND NOT b.conflicted
    AND d.config_digest=$3 AND d.deployment_id=$4 AND d.organization_id=$5)`, g.Subject, g.LocalAccount, s.profileHash, b.Deployment, b.Org).Scan(&ok); e != nil || !ok {
			return errDenied
		}
		if _, e := t.ExecContext(ctx, `INSERT INTO credential_v2.accounts(deployment,account,local_account) VALUES($1,$2,$3)
   ON CONFLICT DO NOTHING`, b.Deployment, g.Account, g.LocalAccount); e != nil {
			return errDenied
		}
		if g.Family != "pat" {
			if _, e := t.ExecContext(ctx, `INSERT INTO public.issuer_peer_bindings(peer_sha256,subject) VALUES($1,$2)
     ON CONFLICT DO NOTHING`, g.peer(), g.Subject); e != nil {
				return errDenied
			}
			if e := t.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM public.issuer_peer_bindings WHERE peer_sha256=$1 AND subject=$2)
    AND NOT EXISTS(SELECT FROM public.peers WHERE key=$3)`, g.peer(), g.Subject, peerText(g)).Scan(&ok); e != nil || !ok {
				return errDenied
			}
		}
		if !one(t.ExecContext(ctx, `INSERT INTO credential_v2.grants(credential,deployment,stream,account,local_account,family,sponsor,
    revision,subject_revision,arm,target,link,device_hash,peer_hash,enrolled_at,valid_until,envelope,proof,scope,
    local_rights,issuer_policy,review_a,review_b,step_up,executor,posture,profile_sha256)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,nullif($12,'')::uuid,$13,nullif($14,''),$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27)`,
			g.ID, b.Deployment, b.Stream, g.Account, g.LocalAccount, g.Family, g.Subject, g.Revision, g.SubjectRevision, s.cfg.Arm, g.Target,
			g.Link, keyHash(g.device()), g.peer(), time.UnixMilli(g.Staged), time.UnixMilli(g.Expires), s.packetHash, proof, scope,
			rightsDigest(g), s.cfg.Policy, s.cfg.ReviewA, s.cfg.ReviewB, s.cfg.StepUp, s.cfg.Executor, s.cfg.Posture, s.profileHash)) {
			return errDenied
		}
		if g.Family != "machine" && !one(t.ExecContext(ctx, `INSERT INTO credential_v2.verifiers(credential,key_id,verifier) VALUES($1,$2,$3)`, g.ID, s.cfg.KeyID, s.cfg.Verifier)) {
			return errDenied
		}
		return s.audit(ctx, t, "import", "active", "", "")
	})
}
func (s *Gateway) audit(ctx context.Context, t *sql.Tx, action, outcome, op, decision string) error {
	g := s.cfg.Grant
	if !one(t.ExecContext(ctx, `INSERT INTO credential_v2.outbox(credential,operation,action,outcome,decision,revision)
 VALUES($1,nullif($2,'')::uuid,$3,$4,nullif($5,'')::uuid,$6)`, g.ID, op, action, outcome, decision, g.Revision)) {
		return errDenied
	}
	return nil
}
func (s *Gateway) guard(ctx context.Context, t *sql.Tx, action string) (Head, bool, error) {
	g, b := s.cfg.Grant, s.binding
	var head Head
	var until time.Time
	var up bool
	err := t.QueryRowContext(ctx, `SELECT head,head_digest,cutoff,is_up FROM credential_v2.guard($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		g.ID, g.Revision, s.packetHash, s.profileHash, b.Deployment, b.Org, b.Issuer, b.Stream, b.Epoch, action, g.LocalTarget).Scan(&head.Cursor, &head.Digest, &until, &up)
	head.Expires = min(until.UnixMilli(), s.validUntil)
	if err != nil || head.Expires <= time.Now().UnixMilli() || head.Cursor < 1 || !pin(head.Digest) {
		return Head{}, false, errDenied
	}
	return head, up, nil
}
func (s *Gateway) limit(ctx context.Context, source string) bool {
	// Scope keys are fixed by enrollment. No attacker-controlled key cardinality.
	g := s.cfg.Grant
	bucket := func(name string) string { return transport.Hash(domain, "bucket", s.binding.Deployment, name) }
	// One clock sample and one round trip for all five scopes. Every writer
	// locks the common site first. A refusal rolls back all five counters.
	return s.tx(ctx, func(t *sql.Tx) error {
		var accepted bool
		err := t.QueryRowContext(ctx, `WITH limits(ord,bucket,cap) AS (VALUES
            (1,$1::text,90),(2,$2::text,24),(3,$3::text,18),(4,$4::text,18),(5,$5::text,15)
        ), charged AS (
            INSERT INTO credential_v2.budget AS b(bucket,window_utc,hits)
            SELECT bucket,date_trunc('second',statement_timestamp()),1 FROM limits ORDER BY ord
            ON CONFLICT(bucket) DO UPDATE SET
              hits=CASE WHEN excluded.window_utc>b.window_utc THEN 1 ELSE least(b.hits+1,1000) END,
              window_utc=greatest(excluded.window_utc,b.window_utc)
            RETURNING bucket,hits
        )
        SELECT count(*)=5 AND bool_and(charged.hits<=limits.cap) FROM charged JOIN limits USING(bucket)`,
			bucket("site"), bucket("family/"+g.Family), bucket("source/"+source), bucket("subject/"+g.Subject), bucket("grant/"+g.ID)).Scan(&accepted)
		if err != nil || !accepted {
			return errDenied
		}
		return nil
	}) == nil
}
func (s *Gateway) challenge(ctx context.Context, op Operation) (Operation, error) {
	g := s.cfg.Grant
	op.Nonce = hex.EncodeToString(random())
	now := time.Now().UnixMilli()
	op.Expires = min(now+30000, g.Expires, s.validUntil)
	if g.Family != "pat" {
		key, e := op.ephemeral(s.challengeKey)
		if e != nil {
			return Operation{}, errDenied
		}
		op.GatewayPeer = raw.EncodeToString(key.PublicKey().Bytes())
	}
	if !op.valid(g, now) {
		return Operation{}, errDenied
	}
	e := s.tx(ctx, func(t *sql.Tx) error {
		if _, _, e := s.guard(ctx, t, op.Action); e != nil {
			return errDenied
		}
		if _, e := t.ExecContext(ctx, `DELETE FROM credential_v2.challenges WHERE credential=$1 AND until_utc<=clock_timestamp()`, g.ID); e != nil {
			return errDenied
		}
		if !one(t.ExecContext(ctx, `INSERT INTO credential_v2.challenges(operation,credential,challenge,until_utc)
   SELECT $1,$2,$3,$4 WHERE (SELECT count(*) FROM credential_v2.challenges WHERE credential=$2 AND NOT spent)<4
    AND NOT EXISTS (SELECT FROM credential_v2.operations WHERE operation=$1)
    AND NOT EXISTS (SELECT FROM credential_v2.operations WHERE credential=$2 AND outcome IN ('pending','unconfirmed'))
    AND NOT EXISTS (SELECT FROM credential_v2.operations WHERE credential=$2 AND action IN ('machine_enroll','setup_redeem') AND action=$5)`,
			op.ID, g.ID, op.hash(), time.UnixMilli(op.Expires), op.Action)) {
			return errDenied
		}
		return nil
	})
	return op, e
}
func (s *Gateway) secret(ctx context.Context, secret []byte) bool {
	g := s.cfg.Grant
	if g.Family == "machine" {
		return len(secret) == 0
	}
	var tag string
	if len(secret) != 32 || s.db.QueryRowContext(ctx, `SELECT verifier FROM credential_v2.verifiers WHERE credential=$1 AND key_id=$2`, g.ID, s.cfg.KeyID).Scan(&tag) != nil {
		return false
	}
	exp, e := hex.DecodeString(tag)
	return e == nil && hmac.Equal(exp, verifyTag(s.pepper, g, secret))
}
func (s *Gateway) use(ctx context.Context, p Proof, secret []byte) (Result, error) {
	g, b, op := s.cfg.Grant, s.binding, p.Operation
	if !s.current() || !op.valid(g, time.Now().UnixMilli()) {
		return Result{}, errDenied
	}
	// Every proof attempt burns its challenge even if credential verification fails.
	if !one(s.db.ExecContext(ctx, `UPDATE credential_v2.challenges SET spent=true
   WHERE operation=$1 AND credential=$2 AND challenge=$3 AND NOT spent AND until_utc>clock_timestamp()`, op.ID, g.ID, op.hash())) ||
		!p.verify(b, g, s.challengeKey, time.Now().UnixMilli()) || !s.secret(ctx, secret) {
		return Result{}, errDenied
	}
	var reservation signedRequest
	var issued Head
	intent := g.intent(b, op)
	if e := s.tx(ctx, func(t *sql.Tx) error {
		head, _, err := s.guard(ctx, t, op.Action)
		if err != nil {
			return errDenied
		}
		issued = head
		reservation, err = s.signer.prepare(b, g, op, head, time.Now().UnixMilli())
		if err != nil {
			return errDenied
		}
		proof, err := json.Marshal(p)
		if err != nil {
			return errDenied
		}
		// Keep pending intent, proof and audit together. The last INSERT must
		// consume exactly one submission before any request may leave the site.
		if !one(t.ExecContext(ctx, `WITH pending AS (
   INSERT INTO credential_v2.operations(operation,credential,revision,action,commitment,request_hash)
   VALUES($1,$2,$3,$4,$5,$6) RETURNING operation,credential,action,revision
  ), submitted AS (
   INSERT INTO credential_v2.submissions(operation,credential,wire_sha256,proof_sha256,client_sha256)
   SELECT operation,credential,$7,$8,$9 FROM pending RETURNING operation,credential
  )
  INSERT INTO credential_v2.outbox(credential,operation,action,outcome,revision)
   SELECT credential,operation,action,'pending',revision FROM pending JOIN submitted USING(operation,credential)`,
			op.ID, g.ID, g.Revision, op.Action, intent, reservation.Expected, digest(reservation.Wire), digest(proof), s.signer.Leaf)) {
			return errDenied
		}
		return nil
	}); e != nil {
		return Result{}, errDenied
	}
	// No Management writer lock is held during the issuer exchange.
	d, e := reservation.send(ctx, s.remote, g, op)
	if e != nil {
		s.unconfirmed(op)
		return Result{}, errDenied
	}
	// fresh checks current ownership both before issuing the check and
	// after recording it. No additional checkout between decision and check.
	freshUntil, e := s.fresh(ctx, op.ID, intent, d.Request, d.ID)
	if e != nil {
		s.unconfirmed(op)
		return Result{}, errDenied
	}
	result := Result{Operation: op.ID, Action: op.Action, Target: g.Target, Outcome: "committed"}
	e = s.tx(ctx, func(t *sql.Tx) error {
		head, up, e := s.guard(ctx, t, op.Action)
		if e != nil || issued.Cursor != head.Cursor || issued.Digest != head.Digest || !p.verify(b, g, s.challengeKey, time.Now().UnixMilli()) {
			return errDenied
		}
		result.Until = min(issued.Expires, head.Expires, d.Expires, op.Expires, freshUntil)
		if g.Family == "machine" {
			result.Until = min(result.Until, time.Now().UnixMilli()+g.LeaseCap)
		}
		if result.Until <= time.Now().UnixMilli() {
			return errDenied
		}
		expiry := time.UnixMilli(result.Until)
		if !one(t.ExecContext(ctx, `UPDATE credential_v2.operations SET outcome='committed',decision=$1,until_utc=$2
    WHERE operation=$3 AND credential=$4 AND commitment=$5 AND request_hash=$6 AND outcome='pending'
    AND clock_timestamp()<$2`, d.ID, expiry, op.ID, g.ID, intent, d.Request)) {
			return errDenied
		}
		if d.evidence.ClientSHA256 != s.signer.Leaf || !one(t.ExecContext(ctx, `INSERT INTO credential_v2.receipts
   (operation,credential,decision,wire_sha256,reply_sha256,client_sha256,signer_sha256,signature)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, op.ID, g.ID, d.ID, digest(reservation.Wire), d.replySHA256, d.evidence.ClientSHA256, d.evidence.SigningSHA256, d.evidence.Signature)) {
			return errDenied
		}
		switch op.Action {
		case "machine_enroll":
			if !one(t.ExecContext(ctx, `INSERT INTO credential_v2.machines(credential,enrollment,latest,deadline) VALUES($1,$2,$2,$3)`, g.ID, op.ID, expiry)) {
				return errDenied
			}
		case "machine_connect":
			if !one(t.ExecContext(ctx, `UPDATE credential_v2.machines SET latest=$2,deadline=$3 WHERE credential=$1`, g.ID, op.ID, expiry)) {
				return errDenied
			}
		case "pat_access":
			result.Online = &up
		case "setup_redeem":
		default:
			return errDenied
		}
		if s.audit(ctx, t, op.Action, "committed", op.ID, d.ID) != nil || !s.current() {
			return errDenied
		}
		now := time.Now()
		if !withinDeadline(ctx, now) || now.UnixMilli() >= result.Until {
			return errDenied
		}
		return nil
	})
	if e != nil {
		s.unconfirmed(op)
		return Result{}, errDenied
	}
	now := time.Now()
	if !withinDeadline(ctx, now) || now.UnixMilli() >= result.Until {
		return Result{}, errDenied
	}
	return result, nil
}
func (s *Gateway) unconfirmed(op Operation) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = s.tx(ctx, func(t *sql.Tx) error {
		if !one(t.ExecContext(ctx, `UPDATE credential_v2.operations SET outcome='unconfirmed' WHERE operation=$1 AND credential=$2 AND outcome='pending'`, op.ID, s.cfg.Grant.ID)) {
			return errDenied
		}
		return s.audit(ctx, t, op.Action, "unconfirmed", op.ID, "")
	})
}
func (s *Gateway) status(ctx context.Context, op string) (Result, error) {
	r := Result{Operation: op, Target: s.cfg.Grant.Target}
	if !id(op) {
		return Result{}, errDenied
	}
	err := s.db.QueryRowContext(ctx, `SELECT action,outcome FROM credential_v2.operations WHERE operation=$1 AND credential=$2`, op, s.cfg.Grant.ID).Scan(&r.Action, &r.Outcome)
	if err != nil {
		return Result{}, errDenied
	}
	if r.Outcome != "committed" && s.current() {
		if err := s.reconcile(ctx, r); err != nil {
			log.Print("owner disposition unresolved, credential remains blocked")
		}
	}
	// Readback can confirm an outcome only. It never reissues rights or PAT data.
	return r, nil
}
