// approval.go|management/server/deployment/approval.go|rev 4.1.0

package deployment

import (
	"crypto/ed25519"
	"encoding/hex"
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
func ReadTrust(path string) (Trust, string, error) {
	var t Trust
	b, e := Read(path)
	if e != nil || Decode(b, &t) != nil || !t.Valid() {
		return Trust{}, "", ErrInvalid
	}
	return t, SHA(b), nil
}
