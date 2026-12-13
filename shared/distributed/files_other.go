// files_other.go|shared/distributed/files_other.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.
//
//go:build !unix

package distributed

import "errors"

func readHAFile(_ string, _ bool, _ int64) ([]byte, error) {
	return nil, errors.New("protected Signal HA inputs require Unix file ownership and permissions")
}
