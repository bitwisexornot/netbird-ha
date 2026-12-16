// server.go|management/server/resourcegate/server.go|rev 4.0.0
package resourcegate

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate"
	pb "github.com/bitwisexornot/netbranch/shared/management/proto"
	log "github.com/sirupsen/logrus"
)

var ErrDisabled = errors.New("private resources disabled")

type Enrollment struct {
	Arm      string `json:"arm,omitempty"`
	Policy   Policy `json:"policy"`
	SeedFile string `json:"seedFile"`
}
type signingProfile struct {
	Version int          `json:"version"`
	ArmFile string       `json:"armFile,omitempty"`
	Entries []Enrollment `json:"entries"`
}
type enrollmentKey struct{ proxy, service string }
type signer struct {
	policy Policy
	key    ed25519.PrivateKey
}
type Manager struct {
	db      *sql.DB
	signers map[enrollmentKey]signer
}

// Open is optional only for an installation without a private proxy. A missing
// or malformed trust profile cannot turn any service into a public application.
func Open(db *sql.DB, path string) (*Manager, error) {
	if path == "" {
		return nil, ErrDisabled
	}
	d, err := deployment.Load(path)
	if err != nil {
		return nil, ErrDenied
	}
	if d.ResourceFile == "" {
		return nil, ErrDisabled
	}
	if db == nil {
		return nil, ErrDenied
	}
	cfg, err := readSigningProfile(d, time.Now().UnixMilli())
	if err != nil {
		return nil, ErrDenied
	}
	var arm string
	if cfg.ArmFile != "" {
		data, e := deployment.Read(cfg.ArmFile)
		if e != nil || (string(data) != "A\n" && string(data) != "B\n") {
			return nil, ErrDenied
		}
		arm = string(data[:1])
	}
	if !journalReady(db) {
		return nil, ErrDenied
	}
	m := &Manager{db: db, signers: make(map[enrollmentKey]signer)}
	for _, entry := range cfg.Entries {
		p := entry.Policy
		if p.Validate() != nil || p.Deployment != d.DeploymentID || p.Org != d.OrganizationID || p.Issuer != d.Issuer {
			return nil, ErrDenied
		}
		if entry.Arm != arm {
			continue
		}
		seed, err := deployment.ReadSecret(entry.SeedFile)
		if err != nil {
			return nil, ErrDenied
		}
		rawSeed, e := hex.DecodeString(strings.TrimSuffix(string(seed), "\n"))
		clear(seed)
		if e != nil || len(rawSeed) != 32 || !deployment.ValidHash(hex.EncodeToString(rawSeed)) {
			return nil, ErrDenied
		}
		priv := ed25519.NewKeyFromSeed(rawSeed)
		clear(rawSeed)
		k := enrollmentKey{p.Proxy, p.Service}
		if _, exists := m.signers[k]; exists || !priv.Public().(ed25519.PublicKey).Equal(p.PublicKey()) {
			return nil, ErrDenied
		}
		m.signers[k] = signer{p, priv}
	}
	return m, nil
}

// Check the new columns and constraints before the node can accept private
// mappings. Startup never creates or repairs operator-owned tables.
func journalReady(db *sql.DB) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var ok bool
	return db.QueryRowContext(ctx, `SELECT NOT pg_is_in_recovery()
        AND current_setting('transaction_read_only') = 'off'
        AND current_setting('fsync')='on' AND current_setting('synchronous_commit') IN ('on','remote_apply')
        AND has_table_privilege('resource_dispatch','SELECT')
        AND has_table_privilege('resource_dispatch','INSERT')
        AND has_table_privilege('resource_dispatch','UPDATE')
        AND (SELECT count(*) FROM pg_constraint WHERE conrelid='resource_dispatch'::regclass
            AND convalidated AND conname IN ('decision_evidence_complete','application_evidence_complete','reservation_evidence_complete'))=3
        AND NOT EXISTS (SELECT management_issued_ms,management_signature,phase_until_ms,policy_sha256,decision_signature,owner_request_sha256,backend_operation,application_receipt FROM resource_dispatch WHERE false)`).Scan(&ok) == nil && ok
}

func (m *Manager) Policy(i *pb.ResourceIntent, token string) (Policy, error) {
	if m == nil || i == nil || token == "" {
		return Policy{}, ErrDenied
	}
	s, ok := m.signers[enrollmentKey{i.ProxyId, i.ServiceId}]
	if !ok || token != s.policy.ProxyTokenID || !s.policy.Matches(i) {
		return Policy{}, ErrDenied
	}
	return s.policy, nil
}

// Apply runs after authenticating the active proxy stream, checking the
// selected mapping and verifying the peer's address, groups and ownership.
// Repeat those checks before dispatch. Record backend observation separately
// since a network timeout cannot be used to infer a business outcome.
func (m *Manager) Apply(ctx context.Context, i *pb.ResourceIntent, token, peerKey string, lease time.Time) (*pb.ResourceProof, error) {
	p, e := m.Policy(i, token)
	if e != nil {
		return nil, e
	}
	digest, e := PeerHash(peerKey)
	if e != nil || digest != i.PeerSha256 {
		return nil, ErrDenied
	}
	tx, e := m.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if e != nil {
		return nil, ErrDenied
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			log.Warn("failed to close resource authorization transaction")
		}
	}()
	now := time.Now()
	until := min(now.Add(5*time.Second).UnixMilli(), p.Until, lease.UnixMilli())
	g := &pb.ResourceProof{OperationId: i.OperationId, IssuedMs: now.UnixMilli()}
	if p.Integrated() {
		h, rev, err := issuerstate.Resource(ctx, tx, p.Audience, i.Subject)
		if err != nil || h.StreamID != p.Stream || h.DeploymentID != p.Deployment || h.OrgID != p.Org || h.Issuer != p.Issuer || h.Audience != p.Audience || h.Epoch != p.Epoch || h.Cursor < 1 || rev < 1 {
			return nil, ErrDenied
		}
		if issuerstate.CheckPeer(ctx, tx, p.Audience, i.PeerSha256, i.Subject, rev) != nil {
			return nil, ErrDenied
		}
		g.Cursor, g.Digest, g.Revision = h.Cursor, h.Digest, rev
		until = min(until, h.Deadline.UnixMilli())
	}
	var listenerExpiry time.Time
	if p.ListenerKey == peerKey || tx.QueryRowContext(ctx, `SELECT v.policy_deadline FROM authority_live_peers v
 JOIN authority_leases l ON l.peer_key=v.peer_key AND l.peer_id=v.peer_id
 WHERE v.peer_key=$1 AND v.account_id=$2 FOR SHARE OF l`, p.ListenerKey, p.Account).Scan(&listenerExpiry) != nil {
		return nil, ErrDenied
	}
	until = min(until, listenerExpiry.UnixMilli())
	var subject string
	var expiry time.Time
	e = tx.QueryRowContext(ctx, `SELECT l.subject::text,v.policy_deadline
 FROM authority_leases l JOIN authority_live_peers v ON v.peer_key=l.peer_key AND v.peer_id=l.peer_id
 WHERE l.peer_key=$1 AND v.account_id=$2 FOR SHARE OF l`, peerKey, p.Account).Scan(&subject, &expiry)
	if e != nil || !deployment.ID(subject) || (p.Integrated() && subject != i.Subject) {
		return nil, ErrDenied
	}
	g.ExpiresMs = min(until, expiry.UnixMilli())
	if g.ExpiresMs <= time.Now().UnixMilli()+100 {
		return nil, ErrDenied
	}
	if !m.transition(ctx, tx, i, g, p) || tx.Commit() != nil || g.ExpiresMs <= time.Now().UnixMilli() {
		return nil, ErrDenied
	}
	return g, nil
}
func (m *Manager) transition(ctx context.Context, tx *sql.Tx, i *pb.ResourceIntent, g *pb.ResourceProof, p Policy) bool {
	d := intentDigest(i)
	if !deployment.ValidHash(d) {
		return false
	}
	backend := ""
	if Mutating(i.Method) {
		backend = BackendOperation(p.Deployment, p.Resource, i.OperationId)
		if !deployment.ValidHash(p.ReceiptKey) {
			return false
		}
	}
	if i.Phase == pb.ResourceIntent_RESERVE {
		if !noDecision(i) || i.ObservedStatus != 0 || i.ApplicationReceipt != "" {
			return false
		}
		if i.ProofSha256 != "" {
			return deployment.ValidHash(i.ProofSha256) && previousReservation(ctx, tx, i, g, p, d, backend)
		}
		commitment := p.ownerDigest(i, g)
		if p.Integrated() && !deployment.ValidHash(commitment) {
			return false
		}
		g.Signature = ed25519.Sign(m.signers[enrollmentKey{p.Proxy, p.Service}].key, p.transcript(i, g))
		g.ProofSha256 = deployment.SHA(g.Signature)
		result, err := tx.ExecContext(ctx, `INSERT INTO resource_dispatch
           (deployment_id,resource_id,operation_id,intent_sha256,proof_sha256,policy_revision,entitlement_revision,head_cursor,head_digest,expires_ms,phase,owner_request_sha256,backend_operation,policy_sha256,management_issued_ms,management_signature,phase_until_ms)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'reserved',NULLIF($11,''),NULLIF($12,'')::uuid,$13,$14,$15,$10) ON CONFLICT DO NOTHING`,
			p.Deployment, p.Resource, i.OperationId, d, g.ProofSha256, p.Revision, g.Revision, g.Cursor, g.Digest, g.ExpiresMs, commitment, backend, i.PolicySha256, g.IssuedMs, g.Signature)
		if err != nil {
			return false
		}
		n, err := result.RowsAffected()
		return err == nil && (n == 1 || n == 0 && previousReservation(ctx, tx, i, g, p, d, backend))
	}
	if !deployment.ValidHash(i.ProofSha256) || (!p.Integrated() && !noDecision(i)) {
		return false
	}
	var decision Decision
	var reply string
	if p.Integrated() {
		var err error
		decision, err = p.verifyDecision(i, g.Revision, i.DecisionSha256, time.Now().UnixMilli())
		if err != nil {
			return false
		}
		reply = deployment.SHA(i.DecisionReply)
		g.ExpiresMs = min(g.ExpiresMs, decision.Expires)
	}
	g.ProofSha256 = i.ProofSha256
	args := []any{p.Deployment, p.Resource, i.OperationId, d, i.ProofSha256, p.Revision, g.Revision, g.Cursor, g.Digest, g.ExpiresMs, i.DecisionSha256, backend}
	// A CAS on the original intent, issuer commitment and current writer
	// position prevents an earlier decision from surviving a head change.
	const bound = ` WHERE deployment_id=$1 AND resource_id=$2 AND operation_id=$3
      AND intent_sha256=$4 AND proof_sha256=$5 AND policy_revision=$6 AND management_signature IS NOT NULL
      AND entitlement_revision=$7 AND head_cursor=$8 AND head_digest=$9
      AND phase_until_ms IS NOT NULL AND LEAST(phase_until_ms,$10::bigint)>extract(epoch from clock_timestamp())*1000
      AND owner_request_sha256 IS NOT DISTINCT FROM NULLIF($11,'')
      AND backend_operation IS NOT DISTINCT FROM NULLIF($12,'')::uuid `
	const result = ` RETURNING LEAST(phase_until_ms,$10::bigint)`
	args = append(args, decision.ID, i.DecisionRequestSha256, reply, i.DecisionSignature, p.DecisionKey, decision.Expires)
	switch i.Phase {
	case pb.ResourceIntent_DISPATCH:
		if i.ObservedStatus != 0 || i.ApplicationReceipt != "" {
			return false
		}
		return tx.QueryRowContext(ctx, `UPDATE resource_dispatch SET phase='dispatched',phase_until_ms=LEAST(phase_until_ms,$10::bigint),dispatched_at=clock_timestamp(),decision_sha256=$11,
        decision_id=NULLIF($13,'')::uuid,decision_request_sha256=NULLIF($14,''),decision_reply_sha256=NULLIF($15,''),
        decision_signature=NULLIF($16,''),decision_signer=NULLIF($17,''),decision_expires_ms=NULLIF($18::bigint,0) `+
			bound+` AND phase='reserved' `+result, args...).Scan(&g.ExpiresMs) == nil
	case pb.ResourceIntent_OBSERVED:
		if i.ObservedStatus < 200 || i.ObservedStatus > 599 {
			return false
		}
		var receipt ApplicationOutcome
		if backend != "" {
			r, err := p.VerifyReceipt(backend, d, i.ApplicationReceipt)
			if err != nil || r.Status != int(i.ObservedStatus) {
				return false
			}
			receipt = r
		} else if i.ApplicationReceipt != "" {
			return false
		}
		args = append(args, i.ObservedStatus, i.ApplicationReceipt, receipt.ID, receipt.Disposition)
		const evidence = ` AND decision_sha256=$11
          AND decision_id IS NOT DISTINCT FROM NULLIF($13,'')::uuid
          AND decision_request_sha256 IS NOT DISTINCT FROM NULLIF($14,'')
          AND decision_reply_sha256 IS NOT DISTINCT FROM NULLIF($15,'')
          AND decision_signature IS NOT DISTINCT FROM NULLIF($16,'')
          AND decision_signer IS NOT DISTINCT FROM NULLIF($17,'')
          AND decision_expires_ms IS NOT DISTINCT FROM NULLIF($18::bigint,0) `
		err := tx.QueryRowContext(ctx, `UPDATE resource_dispatch SET phase='observed',phase_until_ms=LEAST(phase_until_ms,$10::bigint),observed_at=clock_timestamp(),observed_status=$19,
          application_receipt=NULLIF($20,''),application_receipt_id=NULLIF($21,'')::uuid,application_disposition=NULLIF($22,'') `+bound+
			` AND phase='dispatched' `+evidence+result, args...).Scan(&g.ExpiresMs)
		if !errors.Is(err, sql.ErrNoRows) {
			return err == nil
		}
		// The response to an observation may have been lost. An exact
		// duplicate can read the disposition. Never change its timestamp.
		return tx.QueryRowContext(ctx, `SELECT LEAST(phase_until_ms,$10::bigint) FROM resource_dispatch `+
			bound+` AND phase='observed' AND observed_status=$19
               AND application_receipt IS NOT DISTINCT FROM NULLIF($20,'')
               AND application_receipt_id IS NOT DISTINCT FROM NULLIF($21,'')::uuid
               AND application_disposition IS NOT DISTINCT FROM NULLIF($22,'') `+evidence, args...).Scan(&g.ExpiresMs) == nil
	}
	return false
}

// previousReservation returns only the original, still-reserved proof. It
// cannot extend a lease, change a head or release a second DISPATCH.
func previousReservation(ctx context.Context, tx *sql.Tx, i *pb.ResourceIntent, g *pb.ResourceProof, p Policy, d, backend string) bool {
	var owner string
	err := tx.QueryRowContext(ctx, `SELECT management_issued_ms,expires_ms,management_signature,
       proof_sha256,COALESCE(owner_request_sha256,'') FROM resource_dispatch
       WHERE deployment_id=$1 AND resource_id=$2 AND operation_id=$3 AND intent_sha256=$4
         AND policy_revision=$5 AND policy_sha256=$6 AND entitlement_revision=$7
         AND head_cursor=$8 AND head_digest=$9 AND expires_ms<=$10
         AND expires_ms>extract(epoch from clock_timestamp())*1000
         AND backend_operation IS NOT DISTINCT FROM NULLIF($11,'')::uuid
         AND phase='reserved' AND phase_until_ms=expires_ms AND management_signature IS NOT NULL FOR SHARE`,
		p.Deployment, p.Resource, i.OperationId, d, p.Revision, i.PolicySha256, g.Revision, g.Cursor, g.Digest,
		g.ExpiresMs, backend).Scan(&g.IssuedMs, &g.ExpiresMs, &g.Signature, &g.ProofSha256, &owner)
	return err == nil && (i.ProofSha256 == "" || i.ProofSha256 == g.ProofSha256) &&
		p.Verify(i, g, time.Now().UnixMilli()) && owner == p.ownerDigest(i, g)
}
