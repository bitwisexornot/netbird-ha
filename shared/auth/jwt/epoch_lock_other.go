// epoch_lock_other.go|shared/auth/jwt/epoch_lock_other.go|rev 4.1.0
//go:build !linux

package jwt

import "os"

func acquireEpochLock(path string) (func(), error) {
	if err := os.Mkdir(path, 0700); err != nil {
		return nil, ErrEpoch
	}
	return func() { _ = os.Remove(path) }, nil
}
