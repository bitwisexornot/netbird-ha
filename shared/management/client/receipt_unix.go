// receipt_unix.go|shared/management/client/receipt_unix.go|rev 2.0.0
//go:build !windows

package client

import "os"

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func publishJournalFile(source, dest string) error { return os.Rename(source, dest) }
