// approval.go|management/server/deployment/approval.go|rev 2.1.0

package deployment

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Trust comes from an independently administered file. No packet may choose
// which reviewer key verifies its own contents.
type Reviewer struct {
	Operator  string `json:"operator"`
	PublicKey string `json:"publicKey"`
}
type Trust struct {
	Identity     Reviewer `json:"identity"`
	Network      Reviewer `json:"network"`
	Custodian    Reviewer `json:"custodian"`
	Organization string   `json:"organizationID"`
	Deployment   string   `json:"deploymentID"`
	Environment  string   `json:"environment"`
	Cluster      string   `json:"clusterID"`
}
type Plan struct {
	Version     int     `json:"version"`
	Operation   string  `json:"operation_id"`
	Org         string  `json:"org_id"`
	Deployment  string  `json:"deployment_id"`
	Purpose     string  `json:"purpose"`
	Tenant      string  `json:"tenant"`
	Issuer      string  `json:"issuer"`
	Environment string  `json:"environment"`
	Cluster     string  `json:"cluster_id"`
	Source      string  `json:"source_sha256"`
	Target      string  `json:"target_sha256"`
	Mapping     string  `json:"mapping_sha256"`
	Permissions string  `json:"permissions_sha256"`
	Backup      string  `json:"backup_sha256"`
	Review      string  `json:"review_sha256"`
	Predecessor *string `json:"principal_operation_id"`
	Earlier     *string `json:"principal_review_sha256"`
	Expires     int64   `json:"expires_s"`
}
type Signoff struct {
	Operation string `json:"operation_id"`
	Purpose   string `json:"purpose"`
	Review    string `json:"review_sha256"`
	Packet    string `json:"packet_sha256"`
	Status    string `json:"status"`
	Operator  string `json:"operator_id"`
	Duty      string `json:"duty"`
	Expires   int64  `json:"expires_s"`
	Time      int64  `json:"signed_ms"`
}
type Readback struct {
	Operation string    `json:"operation_id"`
	Purpose   string    `json:"purpose"`
	Review    string    `json:"review_sha256"`
	Packet    string    `json:"packet_sha256"`
	Status    string    `json:"status"`
	Expires   int64     `json:"expires_s"`
	Signoffs  []Signoff `json:"signoffs"`
}
type Approvals struct {
	PlanFile           string `json:"planFile"`
	ReceiptFile        string `json:"receiptFile"`
	IdentitySignature  string `json:"identitySignature"`
	NetworkSignature   string `json:"networkSignature"`
	CustodianSignature string `json:"custodianSignature"`
}
type Scope struct {
	Operation, Purpose, Tenant, Issuer, Source, Target, Mapping, Permissions, Backup string
	Predecessor, Earlier, Inventory                                                  string
	Original                                                                         *Archived
}

func (t Trust) Valid() bool {
	if !ID(t.Organization) || !ID(t.Deployment) || t.Organization == t.Deployment || t.Environment == "" || t.Cluster == "" {
		return false
	}
	seen := map[string]bool{}
	for _, r := range []Reviewer{t.Identity, t.Network, t.Custodian} {
		if !ID(r.Operator) || seen[r.Operator] || !ValidHash(r.PublicKey) || seen[r.PublicKey] {
			return false
		}
		seen[r.Operator] = true
		seen[r.PublicKey] = true
	}
	return true
}
func (r Reviewer) Verify(message []byte, signature string) bool {
	pub, e := hex.DecodeString(r.PublicKey)
	sig, err := hex.DecodeString(signature)
	return e == nil && err == nil && len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && hex.EncodeToString(sig) == signature && ed25519.Verify(pub, message, sig)
}
func signoffMessage(version, duty, op string, report, plan []byte) []byte {
	h := sha256.Sum256(report)
	b := append([]byte("wave.migration.signoff."+version+"\x00"+duty+"\x00"+op+"\x00"), h[:]...)
	return append(b, plan...)
}

// VerifyReview checks the exact frozen report including LF, both operator
// signatures, a current dual approval and a separately authenticated offline
// custodian handoff. packet is computed by the local PostgreSQL jsonb codec.
func VerifyReview(t Trust, s Scope, a Approvals, report, raw, receipt []byte, packet string, now time.Time) error {
	var p Plan
	var rb Readback
	var members map[string]json.RawMessage
	if !t.Valid() || len(report) < 2 || !bytes.HasSuffix(report, []byte("\n")) ||
		Decode(raw, &p) != nil || json.Unmarshal(raw, &members) != nil || len(members) != 18 || Decode(receipt, &rb) != nil || !ValidHash(packet) {
		return ErrInvalid
	}
	if p.Version != 1 || p.Org != t.Organization || p.Deployment != t.Deployment || p.Environment != t.Environment || p.Cluster != t.Cluster ||
		p.Operation != s.Operation || !ID(p.Operation) || p.Purpose != s.Purpose || p.Tenant != s.Tenant || p.Issuer != s.Issuer ||
		p.Expires <= now.Unix() || p.Expires-now.Unix() > 86400 || !ValidHash(p.Review) ||
		p.Source != s.Source || p.Target != s.Target || p.Mapping != s.Mapping || p.Permissions != s.Permissions || p.Backup != s.Backup {
		return ErrInvalid
	}
	for _, v := range []string{p.Source, p.Target, p.Mapping, p.Permissions, p.Backup} {
		if !ValidHash(v) {
			return ErrInvalid
		}
	}
	switch p.Purpose {
	case "principal-new", "principal-existing":
		marker := []byte(`"approvalSHA256":"` + p.Review + `"`)
		body := report[:len(report)-1]
		if p.Predecessor != nil || p.Earlier != nil || p.Source != SHA(report) || bytes.Count(body, marker) != 1 || SHA(bytes.Replace(body, marker, []byte(`"approvalSHA256":""`), 1)) != p.Review {
			return ErrInvalid
		}
	case "identity-cutover":
		if string(report) != p.Review+"\n" || p.Predecessor == nil || p.Earlier == nil || !ID(s.Predecessor) || s.Predecessor == p.Operation || !ValidHash(s.Earlier) || s.Earlier == p.Review ||
			*p.Predecessor != s.Predecessor || *p.Earlier != s.Earlier || p.Source == p.Target {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return verifyReadback(t, a, p, rb, report, raw, receipt, packet, now, "v1")
}

func verifyReadback(t Trust, a Approvals, p Plan, rb Readback, report, raw, receipt []byte, packet string, now time.Time, version string) error {
	if len(rb.Signoffs) != 2 || !ValidHash(packet) {
		return ErrInvalid
	}
	if rb.Status != "approved" || rb.Operation != p.Operation || rb.Purpose != p.Purpose || rb.Review != p.Review || rb.Packet != packet || rb.Expires != p.Expires || len(rb.Signoffs) != 2 {
		return ErrInvalid
	}
	approved := 0
	for i, duty := range []string{"identity", "network"} {
		reviewer, sig := t.Identity, a.IdentitySignature
		if i == 1 {
			reviewer, sig = t.Network, a.NetworkSignature
		}
		r := rb.Signoffs[i]
		if r.Duty != duty || r.Operator != reviewer.Operator || r.Review != p.Review || r.Purpose != p.Purpose ||
			r.Operation != p.Operation || r.Packet != packet || r.Expires != p.Expires || r.Time > now.UnixMilli() || r.Time < (p.Expires-86400)*1000 ||
			!reviewer.Verify(signoffMessage(version, duty, r.Operator, report, raw), sig) {
			return ErrInvalid
		}
		switch r.Status {
		case "approved":
			approved++
		case "pending":
		default:
			return ErrInvalid
		}
	}
	if approved != 1 || !t.Custodian.Verify([]byte("netbird-ha/readback/"+version+"\x00"+SHA(raw)+"\x00"+SHA(receipt)), a.CustodianSignature) {
		return ErrInvalid
	}
	return nil
}
