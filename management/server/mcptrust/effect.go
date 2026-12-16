// effect.go|management/server/mcptrust/effect.go|rev 4.0.0
package mcptrust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type executor struct {
	Trust    string `json:"trust"`
	Catalog  string `json:"catalog"`
	Target   string `json:"target"`
	Seed     string `json:"seed"`
	Socket   string `json:"socket"`
	Database string `json:"database"`
}
type value struct {
	Label string `json:"label"`
}
type proposal struct {
	After         value  `json:"after"`
	Arguments     value  `json:"arguments"`
	Before        value  `json:"before"`
	BeforeVersion int64  `json:"beforeVersion"`
	Effect        string `json:"effect"`
	ExpiresMS     int64  `json:"expiresMS"`
	Operation     string `json:"operation"`
	Profile       string `json:"profile"`
	Proposer      string `json:"proposer"`
	Risk          string `json:"risk"`
	Schema        string `json:"schema"`
	Target        string `json:"target"`
	Tool          string `json:"tool"`
	V             int    `json:"v"`
}
type result struct {
	AppliedMS int64  `json:"appliedMS"`
	Claim     string `json:"claim"`
	Digest    string `json:"digest"`
	Operation string `json:"operation"`
	Profile   string `json:"profile"`
	V         int    `json:"v"`
	Version   int64  `json:"version"`
}
type ticket struct {
	Digest    string `json:"digest"`
	Exp       int64  `json:"exp"`
	Iat       int64  `json:"iat"`
	Operation string `json:"operation"`
	Profile   string `json:"profile"`
	V         int    `json:"v"`
}

func (v *Verifier) decide(raw, claim []byte, target string) (proposal, ticket, error) {
	var p proposal
	var t ticket
	denied := func() (proposal, ticket, error) { return proposal{}, ticket{}, errDenied }
	if v.p.Mode != 4 || json.Unmarshal(raw, &p) != nil || p.V != 1 || p.Profile != v.c.ProfileSHA256 || p.Proposer != v.c.Subject || !uuid(p.Operation) || p.Target != target || !id.MatchString(target) || p.Risk != "isolated_fixture" || p.Tool != "set_review_label" || p.Effect != "replace_review_label" || p.Schema != sum([]byte("netbird-ha/mcp/v1/set_review_label")) {
		return denied()
	}
	if p.BeforeVersion < 1 || p.BeforeVersion == math.MaxInt64 || p.Before == p.After || p.After != p.Arguments || !id.MatchString(p.Before.Label) || !id.MatchString(p.After.Label) {
		return denied()
	}
	canon, err := json.Marshal(p)
	if err != nil || !bytes.Equal(raw, canon) || !check(claim, "claim", v.p.Key, &t) || t.V != 1 || t.Digest != sum(append([]byte("netbird-ha/mcp/v1/change\x00"), raw...)) || t.Profile != p.Profile || t.Operation != p.Operation || t.Iat < v.p.Iat || t.Exp > v.p.Exp || t.Exp <= t.Iat || t.Exp-t.Iat > 60 {
		return denied()
	}
	return p, t, nil
}
func local(ctx context.Context, c executor) (*pgx.Conn, error) {
	u, e := user.Current()
	if e != nil || !tool.MatchString(u.Username) || !tool.MatchString(c.Database) || !absolute(c.Socket) || !strings.HasPrefix(c.Socket, "/run/") {
		return nil, errDenied
	}
	for _, k := range os.Environ() {
		if strings.HasPrefix(k, "PG") {
			return nil, errDenied
		}
	}
	d := url.Values{"host": {c.Socket}, "sslmode": {"disable"}, "passfile": {"/dev/null"}}
	return pgx.Connect(ctx, "postgresql://"+u.Username+"@/"+c.Database+"?"+d.Encode())
}

// Apply is an isolated administrative executable. Only the non-networked
// review label can change. A matching retry retrieves the original receipt.
func Apply(path, change, token, out string) error {
	var c executor
	cfg, e := read(path, 8192)
	if e != nil || !strict(cfg, &c) || !absolute(out) || !parents(filepath.Dir(out)) {
		return errDenied
	}
	if _, e := os.Lstat(out); !os.IsNotExist(e) {
		return errDenied
	}
	v, e := openProfile(c.Trust, c.Catalog, true)
	if e != nil {
		return errDenied
	}
	body, b := read(change, 16384)
	claim, x := read(token, 8192)
	if b != nil || x != nil {
		return errDenied
	}
	p, t, e := v.decide(body, claim, c.Target)
	if e != nil {
		return errDenied
	}
	seed, e := read(c.Seed, 32)
	if e != nil || len(seed) != 32 {
		return errDenied
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	pub := hex.EncodeToString(key[32:])
	if pub == v.c.RootKey || pub == v.p.Key {
		return errDenied
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	db, e := local(ctx, c)
	if e != nil {
		return errDenied
	}
	defer db.Close(context.Background())
	h := sum(claim)
	args := []any{p.Profile, p.Target, p.Operation, h, t.Digest}
	var prior *string
	if db.QueryRow(ctx, "select mcp_review.lookup($1,$2,$3,$4,$5)", args...).Scan(&prior) != nil {
		return errDenied
	}
	if prior != nil {
		var r result
		if !check([]byte(*prior), "receipt", pub, &r) || r.V != 1 || r.Version != p.BeforeVersion+1 || r.AppliedMS < t.Iat*1000 || r.AppliedMS >= min(t.Exp*1000, p.ExpiresMS) || r.Operation != p.Operation || r.Digest != t.Digest || r.Claim != h || r.Profile != p.Profile {
			return errDenied
		}
		return publish(out, []byte(*prior))
	}
	// Refuse a stale local checkpoint and require a published claim commitment.
	v.mu.Lock()
	defer v.mu.Unlock()
	done, err := lock(v.c.LedgerDir)
	if err != nil {
		return errDenied
	}
	defer done()
	state, err := v.readState()
	if err != nil || !v.enabled() {
		return errDenied
	}
	s, err := v.advance(state)
	if err != nil || s.Iat < t.Iat || !subset([]string{h}, s.Active) {
		return errDenied
	}
	now := v.now().UnixMilli()
	limit := min(t.Exp*1000, p.ExpiresMS, s.Exp*1000) - 250
	if now < t.Iat*1000 || now >= limit {
		return errDenied
	}
	receipt, err := json.Marshal(result{V: 1, Operation: p.Operation, Profile: p.Profile, Digest: t.Digest, Claim: h, Version: p.BeforeVersion + 1, AppliedMS: now})
	if err != nil {
		return errDenied
	}
	sig := ed25519.Sign(key, append([]byte("netbird-ha/mcp/v1/receipt\x00"), receipt...))
	enc := base64.RawURLEncoding.EncodeToString
	wire := enc(receipt) + "." + enc(sig)
	var ok bool
	args = append(args, p.Before.Label, p.After.Label, p.BeforeVersion, limit, wire)
	if db.QueryRow(ctx, "select mcp_review.apply($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)", args...).Scan(&ok) != nil || !ok {
		return errDenied
	}
	// Verify the exact committed row using the login-scoped history path.
	// A lost response must be reconciled by immutable identity, never by
	// assuming the label change failed or generating a second proposal.
	var committed *string
	if db.QueryRow(ctx, "select mcp_review.lookup($1,$2,$3,$4,$5)", args[:5]...).Scan(&committed) != nil || committed == nil || *committed != wire {
		return errDenied
	}
	return publish(out, []byte(*committed))
}

// publish makes a complete signed receipt visible without overwriting an
// existing path. A crash after linking may leave an alias. Reconcile from
// PostgreSQL to a fresh path and quarantine any abandoned temporary names.
func publish(path string, data []byte) error {
	parent := filepath.Dir(path)
	f, err := os.CreateTemp(parent, ".pending-receipt-*")
	if err != nil {
		return errDenied
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	n, err := f.Write(data)
	if err == nil && n == len(data) {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || n != len(data) || closeErr != nil {
		return errDenied
	}
	if os.Link(tmp, path) != nil || os.Remove(tmp) != nil {
		return errDenied
	}
	dir, err := os.Open(parent)
	if err != nil {
		return errDenied
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return errDenied
	}
	return nil
}
