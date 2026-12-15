// key_wrap.go | client/internal/profilemanager/key_wrap.go | rev 1.0.0
//go:build android || windows

package profilemanager

import "encoding/json"

type publicProfile Config
type protectedProfile struct {
	publicProfile
	ProtectedIdentity []byte `json:"ProtectedIdentity,omitempty"`
}
type keyMaterial struct {
	PrivateKey   string
	SSHKey       string
	AuthKey      string
	PreSharedKey string
}

// Keep profile metadata readable for the profile picker. Bind the key set to
// OS-managed credentials before it reaches any serialized profile or temp file.
func (c Config) MarshalJSON() ([]byte, error) {
	doc := protectedProfile{publicProfile: publicProfile(c)}
	if c.PrivateKey != "" || c.AuthKey != "" || c.SSHKey != "" || c.PreSharedKey != "" {
		keys, err := json.Marshal(keyMaterial{c.PrivateKey, c.SSHKey, c.AuthKey, c.PreSharedKey})
		if err != nil {
			return nil, err
		}
		defer clear(keys)
		doc.ProtectedIdentity, err = wrapKeys(keys, true)
		if err != nil || len(doc.ProtectedIdentity) == 0 {
			return nil, ErrIdentityQuarantined
		}
		doc.PrivateKey, doc.AuthKey, doc.SSHKey, doc.PreSharedKey = "", "", "", ""
	}
	return json.Marshal(doc)
}

func (c *Config) UnmarshalJSON(data []byte) error {
	var doc protectedProfile
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	if len(doc.ProtectedIdentity) > 0 {
		if doc.PrivateKey != "" || doc.AuthKey != "" || doc.SSHKey != "" || doc.PreSharedKey != "" {
			return ErrIdentityQuarantined
		}
		plain, err := wrapKeys(doc.ProtectedIdentity, false)
		if err != nil {
			return ErrIdentityQuarantined
		}
		defer clear(plain)
		var keys keyMaterial
		if json.Unmarshal(plain, &keys) != nil {
			return ErrIdentityQuarantined
		}
		doc.PrivateKey, doc.AuthKey, doc.SSHKey, doc.PreSharedKey = keys.PrivateKey, keys.AuthKey, keys.SSHKey, keys.PreSharedKey
	} else if doc.IdentityPin != "" {
		return ErrIdentityQuarantined
	}
	*c = Config(doc.publicProfile)
	return nil
}
