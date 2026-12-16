// retired_auth_test.go | management/server/http/testing/integration | rev 1.0.0

//go:build integration

package integration

import (
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bitwisexornot/netbranch/management/server/http/testing/testing_tools/channel"
)

func TestRetiredAuthRoutesUnavailable(t *testing.T) {
	handler, _, _ := channel.BuildApiBlackBoxWithRouters(t, "")
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/instance"}, {"POST", "/api/setup"},
		{"GET", "/api/identity-providers"}, {"POST", "/api/users/user/invite"},
		{"PUT", "/api/users/user/password"}, {"POST", "/api/users/invites/nbi_abc/accept"},
		{"GET", "/api/reverse-proxy/callback"}, {"POST", "/api/mcp"},
		{"GET", "/oauth2/.well-known/openid-configuration"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			r := httptest.NewRecorder()
			handler.ServeHTTP(r, httptest.NewRequest(tc.method, tc.path, nil))
			require.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, r.Code)
			require.Empty(t, r.Header().Get("Location"))
			require.Empty(t, r.Header().Values("Set-Cookie"))
		})
	}
	live := httptest.NewRecorder()
	handler.ServeHTTP(live, httptest.NewRequest("GET", "/api/health/management", nil))
	require.Equal(t, http.StatusNoContent, live.Code)
	require.Empty(t, live.Body.Bytes())
}
