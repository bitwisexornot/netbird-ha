// approval_other.go|client/server/approval_other.go|rev 4.1.0
//go:build !linux || android

package server

import (
	"context"

	"github.com/bitwisexornot/netbranch/client/internal/ipcauth"
)

func (s *Server) localApproval(ctx context.Context, id ipcauth.Identity) bool {
	return false
}
