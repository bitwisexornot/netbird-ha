// auth_middleware_test.go|management/server/http/middleware/auth_middleware_test.go|rev 1.0.0
package middleware

import (
	"context"
	"errors"
	"github.com/golang-jwt/jwt/v5"
	"github.com/bitwisexornot/netbranch/management/server/auth"
	"github.com/bitwisexornot/netbranch/management/server/types"
	nbauth "github.com/bitwisexornot/netbranch/shared/auth"
	"github.com/bitwisexornot/netbranch/trustedproxy"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const JWT = "header.payload.signature"

func mockValidateAndParseToken(_ context.Context, token string) (nbauth.UserAuth, *jwt.Token, error) {
	if token != JWT {
		return nbauth.UserAuth{}, nil, errors.New("invalid token")
	}
	return nbauth.UserAuth{UserId: "u", AccountId: "a", ExpiresAt: time.Now().Add(time.Minute)}, &jwt.Token{Valid: true}, nil
}
func mockEnsureUserAccessByJWTGroups(_ context.Context, u nbauth.UserAuth, _ *jwt.Token) (nbauth.UserAuth, error) {
	return u, nil
}

func TestBoundIdentity(t *testing.T) {
	manager := &auth.MockManager{ValidateAndParseTokenFunc: mockValidateAndParseToken, EnsureUserAccessByJWTGroupsFunc: mockEnsureUserAccessByJWTGroups}
	for _, test := range []struct {
		name    string
		headers []string
		ok      bool
	}{
		{"valid", []string{"Bearer " + JWT}, true},
		{"blocked", []string{"Bearer " + JWT}, false},
		{"cross-account", []string{"Bearer " + JWT}, false},
		{"group-failure", []string{"Bearer " + JWT}, false},
		{"extra", []string{"Bearer " + JWT + " extra"}, false},
		{"missing", nil, false},
		{"duplicate", []string{"Bearer " + JWT, "Bearer " + JWT}, false},
		{"pat", []string{"Token nbp_private"}, false},
		{"pat-as-bearer", []string{"Bearer nbp_private"}, false},
		{"invalid", []string{"Bearer bad.compact.value"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			local := &types.User{Id: "u", AccountID: "a", Blocked: test.name == "blocked"}
			if test.name == "cross-account" {
				local.AccountID = "other"
			}
			m := NewAuthMiddleware(manager, nil, func(context.Context, nbauth.UserAuth) error {
				if test.name == "group-failure" {
					return errors.New("storage unavailable")
				}
				return nil
			}, func(context.Context, nbauth.UserAuth) (*types.User, error) { return local, nil }, nil, nil, &trustedproxy.List{})
			called := false
			handler := m.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				_, ok := r.Context().Deadline()
				require.True(t, ok)
				require.Empty(t, r.Header.Get("Authorization"))
			}))
			request := httptest.NewRequest(http.MethodGet, "/api/users", nil)
			for _, value := range test.headers {
				request.Header.Add("Authorization", value)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			require.Equal(t, test.ok, called)
			if !test.ok {
				require.Equal(t, http.StatusUnauthorized, response.Code)
				require.NotContains(t, response.Body.String(), JWT)
			}
		})
	}
}
