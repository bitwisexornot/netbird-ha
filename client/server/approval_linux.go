// approval_linux.go|client/server/approval_linux.go|rev 4.1.0
//go:build linux && !android

package server

import (
	"context"

	"github.com/bitwisexornot/netbranch/client/internal/ipcauth"
	"github.com/bitwisexornot/netbranch/client/internal/portal"
)

func (s *Server) localApproval(ctx context.Context, id ipcauth.Identity) bool {
	actual, err := directCaller(ctx)
	if err != nil || !actual.SameUser(id) || actual.PID != id.PID {
		return false
	}
	s.mutex.Lock()
	owner := ownsProfile(s.config, actual)
	s.mutex.Unlock()
	return owner && portal.ApprovalForeground(ctx, actual.UID, actual.PID)
}
