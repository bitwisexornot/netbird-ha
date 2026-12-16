// keystore_android.go | client/android/keystore_android.go | rev 1.0.0
//go:build android

package android

import "github.com/bitwisexornot/netbranch/client/internal/profilemanager"

// KeyProtector runs the site's non-exportable Android Keystore wrapping key.
type KeyProtector interface {
	Protect(data []byte, seal bool) ([]byte, error)
}

func RegisterKeyProtector(p KeyProtector) error {
	if p == nil {
		return profilemanager.ErrIdentityQuarantined
	}
	return profilemanager.RegisterKeyWrapper(p.Protect)
}
