// witness.go|management/internals/modules/mcpapi/witness.go|rev 4.2.0
package mcpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
)

const witnessDomain = "netbranch/mcp/witness/v1"

type witnessPin struct {
	Socket string `json:"socket"`
	Key    string `json:"key"`
}

// Witnesses binds independently administered publishers to a single enrollment.
type Witnesses struct {
	Version int                   `json:"version"`
	Profile string                `json:"profileSHA256"`
	Account string                `json:"accountID"`
	User    string                `json:"userID"`
	Sources map[string]witnessPin `json:"sources"`
}

type question struct {
	Version int    `json:"version"`
	Tool    string `json:"tool"`
	Scope   string `json:"scope"`
	Nonce   string `json:"nonce"`
}

type evidence struct {
	Tool   string `json:"tool"`
	Scope  string `json:"scope"`
	Sample sample `json:"sample"`
}

type witnessConfig struct {
	Version int    `json:"version"`
	Tool    string `json:"tool"`
	Scope   string `json:"scope"`
	KeyFile string `json:"keyFile"`
	Input   string `json:"input"`
	Source  string `json:"source,omitempty"`
}

func external(tool string) bool {
	switch tool {
	case "get_cluster_health", "list_management_replicas", "get_gateway_health", "get_resource_authorization_status", "list_expiring_certificates", "get_audit_status":
		return true
	}
	return false
}

// LoadWitnesses reads an administrator-owned inventory once at startup.
func LoadWitnesses(path, profile string) (*Witnesses, error) {
	var w Witnesses
	b, e := deployment.Read(path)
	if e != nil || len(b) > 8192 || transport.Decode(b, &w) != nil || w.Version != 1 || !deployment.ValidHash(profile) || w.Profile != profile || !idPattern.MatchString(w.Account) || !idPattern.MatchString(w.User) || len(w.Sources) == 0 {
		return nil, errDenied
	}
	seen := map[string]bool{}
	for t, p := range w.Sources {
		if !external(t) || !deployment.ValidHash(p.Key) || seen[p.Key] || seen[p.Socket] || len(p.Socket) > 100 || filepath.Clean(p.Socket) != p.Socket || !strings.HasPrefix(p.Socket, "/run/") || strings.ContainsRune(p.Socket, 0) {
			return nil, errDenied
		}
		seen[p.Key], seen[p.Socket] = true, true
	}
	return &w, nil
}

func (w *Witnesses) scope(tool string) string {
	return transport.Hash("mcp-witness-v1", CatalogSHA256(), w.Profile, w.Account, w.User, tool)
}

func signedEvidence(raw, body []byte) []byte {
	return bytes.Join([][]byte{[]byte(witnessDomain), raw, body}, []byte{0})
}

func (w *Witnesses) query(ctx context.Context, p *mcptrust.Proof, o operation) object {
	start := time.Now()
	bound, cancel := context.WithDeadline(ctx, start.Add(750*time.Millisecond))
	defer cancel()
	deadline, _ := bound.Deadline()
	trace := beginTrace("reader", start, deadline)
	valid := false
	defer func() { trace.finish(valid) }()
	trace.phase("challenge")
	out := unavailable()
	out["source"] = "live-witness"
	pin, ok := w.Sources[o.Name]
	if !ok || p == nil || p.UserID != w.User || p.AccountID != w.Account || !external(o.Name) {
		return out
	}
	pub, e := hex.DecodeString(pin.Key)
	if e != nil || len(pub) != ed25519.PublicKeySize {
		return out
	}
	var nonce [32]byte
	_, _ = rand.Read(nonce[:])
	raw, e := json.Marshal(question{1, o.Name, w.scope(o.Name), hex.EncodeToString(nonce[:])})
	if e != nil {
		return out
	}
	trace.phase("dial")
	d := net.Dialer{}
	c, e := d.DialContext(bound, "unix", pin.Socket)
	if e != nil {
		return out
	}
	defer c.Close()
	trace.phase("set_deadline")
	uc, ok := c.(*net.UnixConn)
	if !ok || c.SetDeadline(deadline) != nil {
		return out
	}
	trace.phase("write")
	n, e := c.Write(raw)
	if e != nil || n != len(raw) {
		return out
	}
	trace.phase("close_write")
	if uc.CloseWrite() != nil {
		return out
	}
	trace.phase("read")
	reply, e := io.ReadAll(io.LimitReader(c, 4097))
	if e != nil || len(reply) > 4096 || len(reply) <= ed25519.SignatureSize {
		return out
	}
	body := reply[ed25519.SignatureSize:]
	var result sample
	trace.phase("verify")
	if !ed25519.Verify(pub, signedEvidence(raw, body), reply[:ed25519.SignatureSize]) {
		return out
	}
	trace.phase("decode")
	if transport.Decode(body, &result) != nil || bound.Err() != nil || !time.Now().Before(deadline) || result.ExpiresAt-result.ObservedAt > 5 {
		return out
	}
	trace.phase("project")
	projected := projectSample(out, o, result, time.Now().Unix(), false)
	stop := time.Now()
	if bound.Err() != nil || !stop.Before(deadline) || stop.Unix() < result.ObservedAt || projected["status"] == "current" && stop.Unix() >= result.ExpiresAt {
		refused := unavailable()
		refused["source"] = "live-witness"
		return refused
	}
	valid = projected["status"] == "current"
	return projected
}

// Publish answers one bounded socket-activated request. The input, metric and
// signing duty come only from a protected role configuration.
func Publish(path string, in io.Reader, out io.Writer) error {
	return publish(path, in, out, nil, time.Now())
}

// PublishSocket charges dispatch latency to the accepted socket's fixed budget.
func PublishSocket(path string, peer net.Conn, accepted time.Time) error {
	return publish(path, peer, peer, peer, accepted)
}

func publish(path string, in io.Reader, out io.Writer, peer net.Conn, accepted time.Time) (err error) {
	deadline := accepted.Add(500 * time.Millisecond)
	trace := beginTrace("publisher", accepted, deadline)
	defer func() { trace.finish(err == nil) }()
	trace.phase("set_deadline")
	if !time.Now().Before(deadline) || peer != nil && peer.SetDeadline(deadline) != nil {
		return errDenied
	}
	trace.phase("role")
	var cfg witnessConfig
	b, err := deployment.Read(path)
	if err != nil || len(b) > 4096 || transport.Decode(b, &cfg) != nil || cfg.Version != 1 || !external(cfg.Tool) || !deployment.ValidHash(cfg.Scope) || cfg.KeyFile == cfg.Input {
		return errDenied
	}
	trace.phase("request")
	raw, err := io.ReadAll(io.LimitReader(in, 513))
	var q question
	if err != nil || len(raw) > 512 || transport.Decode(raw, &q) != nil || q.Version != 1 || q.Tool != cfg.Tool || q.Scope != cfg.Scope || !deployment.ValidHash(q.Nonce) {
		return errDenied
	}
	trace.phase("seed")
	key, err := deployment.ReadSecret(cfg.KeyFile)
	defer clear(key)
	if err != nil || len(key) != ed25519.SeedSize {
		return errDenied
	}
	secret := ed25519.NewKeyFromSeed(key)
	defer clear(secret)
	trace.phase("input")
	data, err := deployment.Read(cfg.Input)
	if err != nil || len(data) > 65536 {
		return errDenied
	}
	var record evidence
	now := time.Now().Unix()
	switch {
	case cfg.Source == "signal-pair" && cfg.Tool == "get_cluster_health":
		record = evidence{cfg.Tool, cfg.Scope, signalReadiness(data, now, deadline, trace)}
	case cfg.Source != "":
		return errDenied
	case cfg.Tool == "list_expiring_certificates":
		record = evidence{cfg.Tool, cfg.Scope, certificates(data, now)}
	default:
		if len(data) > 4096 || transport.Decode(data, &record) != nil || record.Scope != cfg.Scope || record.Tool != q.Tool {
			return errDenied
		}
	}
	trace.phase("project")
	op, _ := lookup(cfg.Tool)
	if record.Sample.ExpiresAt-record.Sample.ObservedAt > 5 || projectSample(unavailable(), op, record.Sample, now, false)["status"] != "current" {
		return errDenied
	}
	body, err := json.Marshal(record.Sample)
	if err != nil || len(body) > 4096-ed25519.SignatureSize {
		return errDenied
	}
	trace.phase("sign")
	response := append(ed25519.Sign(secret, signedEvidence(raw, body)), body...)
	finish := time.Now()
	if !finish.Before(deadline) || finish.Unix() < record.Sample.ObservedAt || finish.Unix() >= record.Sample.ExpiresAt {
		return errDenied
	}
	trace.phase("write")
	n, err := out.Write(response)
	if err != nil || n != len(response) {
		return errDenied
	}
	return nil
}

// The enrollment inventory consists exclusively of distinct leaf certificates.
// This is an expiry inventory, not a chain validation or revocation decision.
func certificates(raw []byte, now int64) sample {
	var earliest, due int64
	seen := map[string]bool{}
	for len(raw) > 0 {
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return sample{}
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(seen) >= 64 || bytes.Count(raw[:len(raw)-len(rest)], []byte("-----BEGIN")) != 1 {
			return sample{}
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		hash := deployment.SHA(block.Bytes)
		if e != nil || cert.IsCA || seen[hash] || cert.NotBefore.Unix() > now {
			return sample{}
		}
		seen[hash] = true
		stamp := cert.NotAfter.Unix()
		if earliest == 0 || stamp < earliest {
			earliest = stamp
		}
		if stamp <= now+30*86400 {
			due++
		}
		raw = rest
	}
	if earliest == 0 {
		return sample{}
	}
	exp, _ := json.Marshal(earliest)
	count, _ := json.Marshal(due)
	return sample{now, now + 3, map[string]json.RawMessage{"expiresAt": exp, "due": count}}
}
