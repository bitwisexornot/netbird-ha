//go:build !linux

// secure_other.go|management/server/mcptrust/secure_other.go|rev 3.0.0
package mcptrust

import "os"

func owned(os.FileInfo) bool                     { return false }
func secureOpen(string) (*os.File, error)        { return nil, errDenied }
func lock(string) (func(), error)                { return nil, errDenied }
func feedDir(string, uint32, bool) bool          { return false }
func sharedState(string, uint32) ([]byte, error) { return nil, errDenied }
