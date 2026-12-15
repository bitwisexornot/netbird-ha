// key_wrap_android.go | client/internal/profilemanager/key_wrap_android.go | rev 1.0.0
//go:build android

package profilemanager

import "sync"

var androidVault struct {
	sync.RWMutex
	wrap func([]byte, bool) ([]byte, error)
}

// RegisterKeyWrapper installs the app's Keystore bridge once at process start.
func RegisterKeyWrapper(f func([]byte, bool) ([]byte, error)) error {
	androidVault.Lock()
	defer androidVault.Unlock()
	if f == nil || androidVault.wrap != nil {
		return ErrIdentityQuarantined
	}
	androidVault.wrap = f
	return nil
}

func wrapKeys(b []byte, seal bool) ([]byte, error) {
	androidVault.RLock()
	defer androidVault.RUnlock()
	if androidVault.wrap == nil || len(b) == 0 || len(b) > 1<<20 {
		return nil, ErrIdentityQuarantined
	}
	return androidVault.wrap(b, seal)
}
