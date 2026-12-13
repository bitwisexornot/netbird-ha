// files_other.go|shared/distributed/files_other.go|rev 0.85.1
//
//go:build !unix

package distributed

import "errors"

func readHAFile(_ string, _ bool, _ int64) ([]byte, error) {
	return nil, errors.New("protected HA inputs require Unix file ownership and permissions")
}
