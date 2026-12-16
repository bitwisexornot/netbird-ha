package auth

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/sessionkey"
	"github.com/bitwisexornot/netbranch/proxy/auth"
	"github.com/bitwisexornot/netbranch/proxy/internal/proxy"
)

// The removed scheme cannot become public, redirect or inherit a still-signed cookie.
func TestProtect_RetiredInteractiveRouteDenied(t *testing.T) {
	mw := NewMiddleware(log.StandardLogger(), nil, nil)
	kp := generateTestKeyPair(t)
	oidc := &stubScheme{method: auth.MethodOIDC}
	pin := &stubScheme{method: auth.MethodPIN, promptID: "pin"}
	require.ErrorContains(t, mw.AddDomain("example.com", []Scheme{oidc, pin}, kp.PublicKey, time.Hour, "", "", nil, false, nil), "disabled")
	old, err := sessionkey.SignToken(kp.PrivateKey, "old", "user@example.com", "example.com", auth.MethodOIDC, nil, nil, time.Hour)
	require.NoError(t, err)
	h := mw.Protect(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("retired route reached backend") }))
	cookie := &http.Cookie{Name: auth.SessionCookieName, Value: old}
	// Simulate a stale snapshot supplied directly to the middleware.
	mw.AddDomainConfig("example.com", DomainConfig{Schemes: []Scheme{oidc, pin}})
	r := serveWithCookie(t, h, "https://example.com/?nb_session_code=retired", cookie)
	require.Equal(t, http.StatusForbidden, r.Code)
	require.Empty(t, r.Header().Get("Location"))
	require.NoError(t, mw.AddDomain("example.com", []Scheme{pin}, kp.PublicKey, time.Hour, "", "", nil, false, nil))
	r = serveWithCookie(t, h, "https://example.com/", cookie)
	require.Equal(t, http.StatusUnauthorized, r.Code)
	require.Empty(t, r.Header().Values("Set-Cookie"))
}

// TestProtect_NonOIDCSessionCookieIgnoresGroupRestriction locks the scope of the
// gate: PIN, password and header credentials carry no group identity and are
// authorised by the secret itself, exactly as management validates them.
func TestProtect_NonOIDCSessionCookieIgnoresGroupRestriction(t *testing.T) {
	mw := NewMiddleware(log.StandardLogger(), nil, nil)
	kp := generateTestKeyPair(t)

	scheme := &stubScheme{method: auth.MethodPIN, promptID: "pin"}
	require.NoError(t, mw.AddDomain("example.com", []Scheme{scheme}, kp.PublicKey, time.Hour, "acct-1", "svc-1", nil, false, []string{"grp-allowed"}))

	token, err := sessionkey.SignToken(kp.PrivateKey, "pin-user", "", "example.com", auth.MethodPIN, nil, nil, time.Hour)
	require.NoError(t, err)

	handler := mw.Protect(newPassthroughHandler())
	rec := serveWithCookie(t, handler, "https://example.com/", &http.Cookie{Name: auth.SessionCookieName, Value: token})

	assert.Equal(t, http.StatusOK, rec.Code, "a PIN session must not be gated on OIDC group membership")
}

func TestGroupSetDropsEmptyEntries(t *testing.T) {
	assert.Nil(t, groupSet(nil), "no groups means unrestricted")
	assert.Nil(t, groupSet([]string{"", ""}), "blank ids must not restrict access to nothing reachable")
	assert.Equal(t, map[string]struct{}{"a": {}}, groupSet([]string{"a", ""}))
}

// serveWithCookie drives the middleware over TLS with captured data attached,
// optionally carrying a session cookie.
func serveWithCookie(t *testing.T, handler http.Handler, url string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, url, nil)
	req.TLS = &tls.ConnectionState{}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	req = req.WithContext(proxy.WithCapturedData(req.Context(), proxy.NewCapturedData("")))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}
