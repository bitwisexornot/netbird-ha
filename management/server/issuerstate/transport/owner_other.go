// owner_other.go|management/server/issuerstate/transport/owner_other.go|rev 2.0.0
//go:build !unix

package transport

import "os"

func owned(os.FileInfo) bool { return false }
