// mcp_admin.go|management/internals/server/mcp_admin.go|rev 3.0.0
package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/gorilla/mux"

	"github.com/bitwisexornot/netbranch/management/internals/modules/mcpadmin"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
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
	binding := func() (mcptrust.Status, error) {
		v := h.mcp
		if v == nil {
			return mcptrust.Status{}, errors.New("MCP unavailable")
		}
		// The commissioned verifier populates the immutable local identity
		// before it checks live state. Discard all grant and feed fields.
		issuer, tenant, _, pin, epoch, _ := v.Binding()
		st, _ := v.Status()
		if st.AccountID == "" || issuer != s.Config.Identity.Issuer || tenant != st.Tenant ||
			epoch < 1 || st.Epoch != epoch || pin != st.ProfileSHA256 {
			return mcptrust.Status{}, errors.New("MCP enrollment unavailable")
		}
		return mcptrust.Status{AccountID: st.AccountID, Tenant: tenant, ProfileSHA256: pin}, nil
	}
	router.Handle("/mcp-admin", mcpadmin.Handler{Identity: s.Config.Identity, Authority: h.authority, State: read, SuspensionBinding: binding}).
		Methods(http.MethodGet, http.MethodPost)
}

func (s *BaseServer) mcpSuspended(ctx context.Context, accountID string) bool {
	h := s.managementHA
	return h == nil || mcpadmin.Suspended(ctx, h.authority, accountID)
}
