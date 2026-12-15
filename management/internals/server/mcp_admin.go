// mcp_admin.go|management/internals/server/mcp_admin.go|rev 3.0.0
package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/mcpadmin"
	"github.com/netbirdio/netbird/management/server/mcptrust"
)

func (s *BaseServer) registerMCPAdmin(router *mux.Router) {
	h := s.managementHA
	if h == nil || h.mcpConfigFile == "" {
		return
	}
	read := func() (mcptrust.Status, error) {
		if h.mcp == nil {
			return mcptrust.Status{}, errors.New("MCP unavailable")
		}
		return h.mcp.Status()
	}
	router.Handle("/mcp-admin", mcpadmin.Handler{Identity: s.Config.Identity, Authority: h.authority, State: read}).
		Methods(http.MethodGet, http.MethodPost)
}

func (s *BaseServer) mcpSuspended(ctx context.Context, accountID string) bool {
	h := s.managementHA
	return h == nil || mcpadmin.Suspended(ctx, h.authority, accountID)
}
