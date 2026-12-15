// owner_other.go|management/server/deployment/owner_other.go|rev 2.0.0

//go:build !linux

package deployment

import "os"

// The private Management installation is Linux only.
func owned(os.FileInfo, bool, bool) bool { return false }
