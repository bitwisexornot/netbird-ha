// mcp_observer.go|management/internals/server/mcp_observer.go|rev 3.0.0
package server

import (
	"context"

	"github.com/bitwisexornot/netbranch/management/internals/modules/mcpobserve"
	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
)

func (s *BaseServer) mcpObservation(ctx context.Context, p *mcptrust.Proof, d deployment.Profile, tool string) (map[string]any, int64, int64) {
	return mcpobserve.Read(ctx, s.managementHA.authority.DB(nil).Statement.ConnPool, p, d, tool)
}
