// server.go|management/server/resourcegate/server.go|rev 2.0.0
package resourcegate

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"github.com/netbirdio/netbird/management/server/deployment"
	"github.com/netbirdio/netbird/management/server/issuerstate"
	"github.com/netbirdio/netbird/management/server/issuerstate/transport"
	pb "github.com/netbirdio/netbird/shared/management/proto"
	"strings"
	"time"
)

type Enrollment struct {
	Policy   Policy `json:"policy"`
	SeedFile string `json:"seedFile"`
}
type signingProfile struct {
	Version int          `json:"version"`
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
		return nil, nil
	}
	d, err := deployment.Load(path)
	if err != nil {
		return nil, ErrDenied
	}
	if d.ResourceFile == "" {
		return nil, nil
	}
	raw, err := deployment.Read(d.ResourceFile)
	var cfg signingProfile
	if err != nil || deployment.SHA(raw) != d.ResourceSHA256 || transport.Decode(raw, &cfg) != nil || cfg.Version != 2 || len(cfg.Entries) == 0 || len(cfg.Entries) > 256 || db == nil {
		return nil, ErrDenied
	}
	m := &Manager{db: db, signers: make(map[enrollmentKey]signer)}
	for _, entry := range cfg.Entries {
		p := entry.Policy
		if p.Validate() != nil || p.Deployment != d.DeploymentID || p.Org != d.OrganizationID || p.Issuer != d.Issuer {
			return nil, ErrDenied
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
	defer tx.Rollback()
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
	var result sql.Result
	var e error
	switch i.Phase {
	case pb.ResourceIntent_RESERVE:
		if i.ProofSha256 != "" || i.DecisionSha256 != "" || i.ObservedStatus != 0 {
			return false
		}
		g.Signature = ed25519.Sign(m.signers[enrollmentKey{p.Proxy, p.Service}].key, p.transcript(i, g))
		g.ProofSha256 = deployment.SHA(g.Signature)
		result, e = tx.ExecContext(ctx, `INSERT INTO resource_dispatch
   (deployment_id,resource_id,operation_id,intent_sha256,proof_sha256,policy_revision,entitlement_revision,head_cursor,head_digest,expires_ms,phase)
   VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'reserved') ON CONFLICT DO NOTHING`,
			p.Deployment, p.Resource, i.OperationId, d, g.ProofSha256, p.Revision, g.Revision, g.Cursor, g.Digest, g.ExpiresMs)
	case pb.ResourceIntent_DISPATCH, pb.ResourceIntent_OBSERVED:
		if !deployment.ValidHash(i.ProofSha256) || (p.Integrated() && !deployment.ValidHash(i.DecisionSha256)) || (!p.Integrated() && i.DecisionSha256 != "") {
			return false
		}
		g.ProofSha256 = i.ProofSha256
		if i.Phase == pb.ResourceIntent_DISPATCH {
			if i.ObservedStatus != 0 {
				return false
			}
			e = tx.QueryRowContext(ctx, `UPDATE resource_dispatch SET phase='dispatched',dispatched_at=clock_timestamp(),decision_sha256=$6
    WHERE deployment_id=$1 AND resource_id=$2 AND operation_id=$3 AND intent_sha256=$4 AND proof_sha256=$5 AND phase='reserved'
     AND policy_revision=$7 AND entitlement_revision=$8 AND head_cursor=$9 AND head_digest=$10 AND expires_ms>extract(epoch from clock_timestamp())*1000
     RETURNING LEAST(expires_ms,$11::bigint)`, p.Deployment, p.Resource, i.OperationId, d, i.ProofSha256, i.DecisionSha256, p.Revision, g.Revision, g.Cursor, g.Digest, g.ExpiresMs).Scan(&g.ExpiresMs)
			return e == nil
		}
		if i.ObservedStatus < 200 || i.ObservedStatus > 599 {
			return false
		}
		result, e = tx.ExecContext(ctx, `UPDATE resource_dispatch SET phase='observed',observed_at=clock_timestamp(),observed_status=$7
    WHERE deployment_id=$1 AND resource_id=$2 AND operation_id=$3 AND intent_sha256=$4 AND proof_sha256=$5 AND decision_sha256=$6 AND phase='dispatched'`,
			p.Deployment, p.Resource, i.OperationId, d, i.ProofSha256, i.DecisionSha256, i.ObservedStatus)
	default:
		return false
	}
	if e != nil {
		return false
	}
	n, e := result.RowsAffected()
	return e == nil && n == 1
}
