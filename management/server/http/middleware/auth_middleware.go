// auth_middleware.go|management/server/http/middleware/auth_middleware.go|rev 3.0.0

package middleware

import (
	"context"
	"errors"
	"github.com/bitwisexornot/netbranch/management/internals/modules/mcpapi"
	"github.com/bitwisexornot/netbranch/management/internals/shared/db"
	"github.com/bitwisexornot/netbranch/management/server/authority"
	"gorm.io/gorm"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel/metric"

	serverauth "github.com/bitwisexornot/netbranch/management/server/auth"
	nbcontext "github.com/bitwisexornot/netbranch/management/server/context"
	"github.com/bitwisexornot/netbranch/management/server/http/middleware/bypass"
	"github.com/bitwisexornot/netbranch/management/server/types"
	"github.com/bitwisexornot/netbranch/shared/auth"
	"github.com/bitwisexornot/netbranch/shared/management/http/util"
	"github.com/bitwisexornot/netbranch/shared/management/status"
	"github.com/bitwisexornot/netbranch/shared/ratelimit"
	"github.com/bitwisexornot/netbranch/trustedproxy"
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
		if u, ok := mcpapi.ReadIdentity(r); ok {
			// This exact internal GET is already verified against the live local
			// subject, account, role, suspensions and the independent MCP stream.
			// Reject authority-protected write transactions even on a future route drift.
			ctx := db.WithWriteAuthority(r.Context(), func(context.Context, gorm.ConnPool) error { return errors.New("read-only identity") })
			h.ServeHTTP(w, nbcontext.SetUserAuthInRequest(r.WithContext(ctx), u))
			return
		}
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
		if u.AuthorityVersion == 2 {
			manager, ok := m.authManager.(serverauth.PeerManager)
			if !ok || manager.Authority() == nil {
				http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
				return
			}
			check := func() bool {
				q, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
				defer stop()
				return manager.Authority().CheckAccess(q, u) == nil
			}
			guard := &checkedResponse{ResponseWriter: w, check: check, cancel: cancel}
			if !guard.valid() {
				return
			}
			bound := db.WithWriteAuthority(ctx, manager.Authority().Writer(u))
			h.ServeHTTP(guard, r.WithContext(bound))
			if !guard.sent {
				guard.WriteHeader(http.StatusOK)
			}
			return
		}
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

// checkedResponse gates the first header and each subsequent protected write.
// Do not expose Hijack or an unguarded writer for an unbounded upgrade.
type checkedResponse struct {
	http.ResponseWriter
	check        func() bool
	cancel       context.CancelFunc
	sent, denied bool
}

func (w *checkedResponse) valid() bool {
	if w.denied {
		return false
	}
	if w.check() {
		return true
	}
	w.denied = true
	w.cancel()
	if !w.sent {
		clear(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		w.ResponseWriter.WriteHeader(http.StatusUnauthorized)
		w.sent = true
	}
	return false
}
func (w *checkedResponse) WriteHeader(status int) {
	if !w.sent && w.valid() {
		w.ResponseWriter.WriteHeader(status)
		w.sent = true
	}
}
func (w *checkedResponse) Write(data []byte) (int, error) {
	if !w.valid() {
		return 0, context.Canceled
	}
	w.sent = true
	return w.ResponseWriter.Write(data)
}
func (w *checkedResponse) Flush() {
	if !w.valid() {
		return
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		w.sent = true
		f.Flush()
	}
}
