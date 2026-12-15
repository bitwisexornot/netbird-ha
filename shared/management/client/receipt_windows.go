// receipt_windows.go|shared/management/client/receipt_windows.go|rev 2.0.0
//go:build windows

package client

import "golang.org/x/sys/windows"

// Windows does not offer Unix directory fsync. Publish flushed same-volume
// files with write-through and reject redirected journal directories.
// A lost delete can only recall a pending operation, never grant a lease.
func syncDirectory(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attr, err := windows.GetFileAttributes(p)
	if err != nil || attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attr&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errUnresolved
	}
	return nil
}

func publishJournalFile(source, dest string) error {
	from, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dest)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH|windows.MOVEFILE_REPLACE_EXISTING)
}
