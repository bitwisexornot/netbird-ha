package middleware

import (
	"context"
	"errors"
	"github.com/netbirdio/netbird/management/server/authority"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel/metric"

	serverauth "github.com/netbirdio/netbird/management/server/auth"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/http/middleware/bypass"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/shared/ratelimit"
	"github.com/netbirdio/netbird/trustedproxy"
)

type EnsureAccountFunc func(ctx context.Context, userAuth auth.UserAuth) (string, string, error)
type SyncUserJWTGroupsFunc func(ctx context.Context, userAuth auth.UserAuth) error

type GetUserFromUserAuthFunc func(ctx context.Context, userAuth auth.UserAuth) (*types.User, error)

// AuthMiddleware middleware to authorize verified Dashboard sessions
type AuthMiddleware struct {
	authManager         serverauth.Manager
	ensureAccount       EnsureAccountFunc
	getUserFromUserAuth GetUserFromUserAuthFunc
	syncUserJWTGroups   SyncUserJWTGroupsFunc
	rateLimiter         *ratelimit.APIRateLimiter

	trustedProxies *trustedproxy.List
}

// NewAuthMiddleware instance constructor
func NewAuthMiddleware(
	authManager serverauth.Manager,
	ensureAccount EnsureAccountFunc,
	syncUserJWTGroups SyncUserJWTGroupsFunc,
	getUserFromUserAuth GetUserFromUserAuthFunc,
	rateLimiter *ratelimit.APIRateLimiter,
	meter metric.Meter,
	trustedProxies *trustedproxy.List,
) *AuthMiddleware {
	return &AuthMiddleware{
		authManager:         authManager,
		ensureAccount:       ensureAccount,
		syncUserJWTGroups:   syncUserJWTGroups,
		getUserFromUserAuth: getUserFromUserAuth,
		rateLimiter:         rateLimiter,

		trustedProxies: trustedProxies,
	}
}

// Handler accepts one route-bound credential. A failed check cannot fall back
// to another credential type or create a local account.
func (m *AuthMiddleware) Handler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if bypass.ShouldBypass(r.URL.Path, h, w, r) {
			return
		}
		values := r.Header.Values("Authorization")
		if len(values) != 1 || m.checkJWTFromRequest(r, strings.Split(values[0], " ")) != nil {
			util.WriteError(r.Context(), status.Errorf(status.Unauthorized, "invalid or expired credential"), w)
			return
		}
		u, err := nbcontext.GetUserAuthFromRequest(r)
		if err != nil || !time.Now().Before(u.ExpiresAt) {
			util.WriteError(r.Context(), status.Errorf(status.Unauthorized, "expired session"), w)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), u.ExpiresAt)
		defer cancel()
		r.Header.Del("Authorization")
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

func getTokenFromJWTRequest(parts []string) (string, error) {
	if len(parts) != 2 || parts[0] != "Bearer" || len(parts[1]) == 0 || len(parts[1]) > 7168 || strings.ContainsAny(parts[1], "\t\n\r,") || strings.Count(parts[1], ".") != 2 {
		return "", errors.New("invalid authorization")
	}
	return parts[1], nil
}

func (m *AuthMiddleware) checkJWTFromRequest(r *http.Request, parts []string) error {
	value, err := getTokenFromJWTRequest(parts)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if ip := m.trustedProxies.ResolveClientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For")); ip.IsValid() {
		ctx = nbcontext.SetClientIP(ctx, ip)
	}
	u, t, err := m.authManager.ValidateAndParseToken(ctx, value)
	if err != nil {
		if errors.Is(err, authority.ErrGroupWithdrawal) {
			if syncErr := m.syncUserJWTGroups(ctx, u); syncErr != nil {
				return syncErr
			}
		}
		return err
	}
	u, err = m.authManager.EnsureUserAccessByJWTGroups(ctx, u, t)
	if err != nil {
		return err
	}
	bound, cancel := context.WithDeadline(ctx, u.ExpiresAt)
	defer cancel()
	if err = m.syncUserJWTGroups(bound, u); err != nil {
		return err
	}
	local, err := m.getUserFromUserAuth(bound, u)
	if err != nil || local == nil || local.IsBlocked() || local.Id != u.UserId || local.AccountID != u.AccountId || bound.Err() != nil {
		return errors.New("inactive principal")
	}
	*r = *nbcontext.SetUserAuthInRequest(r.WithContext(ctx), u)
	return nil
}
