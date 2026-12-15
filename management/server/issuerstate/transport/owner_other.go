// owner_other.go|management/server/issuerstate/transport/owner_other.go|rev 2.1.0
//go:build !unix

package transport

import "os"

func openRegular(string) (*os.File, error) { return nil, ErrInvalid }
func owned(os.FileInfo) bool               { return false }
