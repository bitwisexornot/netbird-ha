// admin_test.go|management/internals/modules/mcpadmin/admin_test.go|rev 4.0.0
package mcpadmin

import (
	"context"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/bitwisexornot/netbranch/management/internals/shared/db"
	nbcontext "github.com/bitwisexornot/netbranch/management/server/context"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	"github.com/bitwisexornot/netbranch/shared/auth"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
)

var adminDSN = flag.String("mcp-admin-test-dsn-file", "", "protected disposable mcpadmin_test database file")
var schema = flag.String("mcp-admin-test-schema", "../../server/mcp_suspensions.sql", "migration SQL path")

var profile = nbjwt.Profile{Issuer: "https://issuer.example", DashboardOrigin: "https://console.example", Tenant: "demo"}

func fixture(method string, data string) (*http.Request, auth.UserAuth) {
	r := httptest.NewRequest(method, "/api/mcp-admin", strings.NewReader(data))
	r.Host = "console.example"
	r.Header.Set("Origin", profile.DashboardOrigin)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Request-ID", uuid.NewString())
	return r, auth.UserAuth{AuthorityVersion: 2, Issuer: profile.Issuer, Audience: nbjwt.DashboardAudience,
		UserId: "user", AccountId: "site", Subject: "31ac9d11-ae0d-48f2-b264-8866385ac44a", IssuedAt: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(time.Minute)}
}

func TestAdminBoundary(t *testing.T) {
	require.True(t, Suspended(context.Background(), nil, "site"))
	for _, alter := range []func(*http.Request, *auth.UserAuth){
		func(r *http.Request, u *auth.UserAuth) { u.IsChild = true },
		func(r *http.Request, u *auth.UserAuth) { u.IsPAT = true },
		func(r *http.Request, u *auth.UserAuth) { u.AuthorityVersion = 1 },
		func(r *http.Request, u *auth.UserAuth) { u.ExpiresAt = time.Now() },
		func(r *http.Request, u *auth.UserAuth) { u.IssuedAt = time.Now().Add(-61 * time.Second) },
		func(r *http.Request, u *auth.UserAuth) { u.Audience = nbjwt.CLIAudience },
		func(r *http.Request, u *auth.UserAuth) { u.Audience = "netbranch-mcp" },
		func(r *http.Request, u *auth.UserAuth) { r.Host = "other.example" },
		func(r *http.Request, u *auth.UserAuth) { r.Header.Set("Origin", "https://other.example") },
		func(r *http.Request, u *auth.UserAuth) { r.Header.Del("Origin") },
		func(r *http.Request, u *auth.UserAuth) { r.Header.Add("X-Request-ID", uuid.NewString()) },
		func(r *http.Request, u *auth.UserAuth) { r.Header.Add("Cookie", "session=fixture") },
		func(r *http.Request, u *auth.UserAuth) { r.Header.Add("Content-Encoding", "gzip") },
		func(r *http.Request, u *auth.UserAuth) { r.URL.RawQuery = "tenant=demo" },
		func(r *http.Request, u *auth.UserAuth) { r.URL.Path = "/api/mcp" },
		func(r *http.Request, u *auth.UserAuth) { r.URL.RawPath = "/api/%6dcp-admin" },
		func(r *http.Request, u *auth.UserAuth) { r.Method = http.MethodGet },
	} {
		r, u := fixture(http.MethodPost, "{}")
		require.True(t, validRequest(r, profile, u, time.Now()))
		alter(r, &u)
		require.False(t, validRequest(r, profile, u, time.Now()))
	}
}

func TestAdminPrimary(t *testing.T) {
	if *adminDSN == "" {
		t.Skip("needs an isolated empty mcpadmin_test PostgreSQL database")
	}
	fi, err := os.Lstat(*adminDSN)
	require.NoError(t, err)
	require.True(t, fi.Mode().IsRegular() && fi.Mode().Perm()&0077 == 0)
	dsn, err := os.ReadFile(*adminDSN)
	require.NoError(t, err)
	g, err := gorm.Open(postgres.Open(strings.TrimSpace(string(dsn))), &gorm.Config{})
	require.NoError(t, err)
	conn, err := db.NewConn(t.Context(), g, db.PostgresStoreEngine, nil)
	require.NoError(t, err)
	defer conn.Close()
	var dbName string
	require.NoError(t, g.Raw("SELECT current_database()").Row().Scan(&dbName))
	require.Equal(t, "mcpadmin_test", dbName)
	// CREATE without IF NOT EXISTS ensures no existing table is reused.
	require.NoError(t, g.Exec(`CREATE TABLE public.users(id text, account_id text, role text, blocked bool, pending_approval bool, is_service_user bool);
 CREATE TABLE public.authority_bindings(user_id text, account_id text, subject uuid, approved_role text, disabled bool, conflicted bool, fenced_at bigint NOT NULL DEFAULT 0);
 INSERT INTO public.users VALUES ('user','site','owner',false,false,false);
 INSERT INTO public.authority_bindings VALUES('user','site','31ac9d11-ae0d-48f2-b264-8866385ac44a','owner',false,false)`).Error)
	defer g.Exec("DROP TABLE public.users,public.authority_bindings")
	require.True(t, Suspended(t.Context(), conn, "site"))
	migration, err := os.ReadFile(*schema)
	require.NoError(t, err)
	require.NoError(t, g.Exec(string(migration)).Error)
	defer g.Exec("DROP TABLE public.mcp_suspensions")
	digest := strings.Repeat("a", 64)
	handler := Handler{Identity: profile, Authority: conn, State: func() (mcptrust.Status, error) {
		return mcptrust.Status{AccountID: "site", Tenant: "demo", ClientID: "private-client", ProfileSHA256: digest}, nil
	}}
	binding := func() (mcptrust.Status, error) {
		return mcptrust.Status{AccountID: "site", Tenant: "demo", ProfileSHA256: digest}, nil
	}
	handler.SuspensionBinding = binding
	proofProfile := digest
	count := 0
	revoke := false
	receiptOnly := false
	actor := "user"
	operation := uuid.NewString()
	subject := "31ac9d11-ae0d-48f2-b264-8866385ac44a"
	request := func(method, data string, code int) string {
		t.Helper()
		r, u := fixture(method, data)
		r.Header.Set("X-Request-ID", operation)
		u.MCPStopSHA256 = stopDigest("site", proofProfile, operation)
		u.Subject = subject
		u.UserId = actor
		if receiptOnly {
			r.Header.Set("X-MCP-Stop-Only", "1")
		}
		writer := func(context.Context, gorm.ConnPool) error {
			count++
			if revoke && count%2 == 0 {
				return errors.New("withdrawn")
			}
			return nil
		}
		ctx := db.WithWriteAuthority(r.Context(), writer)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, nbcontext.SetUserAuthInRequest(r.WithContext(ctx), u))
		require.Equal(t, code, w.Code)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		return w.Body.String()
	}
	reply := request(http.MethodGet, "", 200)
	require.NotContains(t, reply, "private-client")
	require.Contains(t, reply, `"suspendedAt":0`)
	require.False(t, Suspended(t.Context(), conn, "site"))
	body := `{"accountID":"site","profileSHA256":"` + digest + `"}`
	proofProfile = strings.Repeat("0", 64)
	request(http.MethodPost, body, 403)
	proofProfile = digest
	require.NoError(t, g.Exec("UPDATE public.authority_bindings SET fenced_at=extract(epoch FROM now())::bigint").Error)
	request(http.MethodPost, body, 403)
	require.NoError(t, g.Exec("UPDATE public.authority_bindings SET fenced_at=0").Error)
	request(http.MethodPost, body+" ", 400)
	request(http.MethodPost, strings.Replace(body, "site", "other", 1), 400)
	revoke = true
	request(http.MethodPost, body, 503)
	require.False(t, Suspended(t.Context(), conn, "site"))
	revoke = false
	require.NoError(t, g.Exec("UPDATE public.users SET role='admin'").Error)
	request(http.MethodPost, body, 403)
	request(http.MethodGet, "", 403)
	receiptOnly = true
	request(http.MethodGet, "", 403)
	receiptOnly = false
	require.NoError(t, g.Exec("UPDATE public.users SET role='owner'").Error)
	current := handler.State
	handler.State = func() (mcptrust.Status, error) {
		return mcptrust.Status{}, errors.New("stale feed")
	}
	request(http.MethodGet, "", 503)
	receiptOnly = true
	require.JSONEq(t, `{"accountID":"site","profileSHA256":"`+digest+`","suspendedAt":0,"operationID":"","recordedProfileSHA256":"","recordedByViewer":false}`, request(http.MethodGet, "", 200))
	request(http.MethodPost, body, 403)
	receiptOnly = false
	handler.SuspensionBinding = nil
	request(http.MethodPost, body, 503)
	handler.SuspensionBinding = func() (mcptrust.Status, error) {
		return mcptrust.Status{AccountID: "site", Tenant: "demo"}, nil
	}
	request(http.MethodPost, body, 503)
	handler.SuspensionBinding = func() (mcptrust.Status, error) {
		return mcptrust.Status{AccountID: "other", Tenant: "demo", ProfileSHA256: digest}, nil
	}
	request(http.MethodPost, body, 403)
	handler.SuspensionBinding = binding
	request(http.MethodPost, strings.ReplaceAll(body, digest, strings.Repeat("f", 64)), 400)
	require.False(t, Suspended(t.Context(), conn, "site"))
	request(http.MethodPost, body, 204)
	request(http.MethodGet, "", 503)
	receiptOnly = true
	stopped := request(http.MethodGet, "", 200)
	require.Contains(t, stopped, `"operationID":"`)
	require.NotContains(t, stopped, `"operationID":""`)
	require.NotContains(t, stopped, `"tools"`)
	require.NotContains(t, stopped, `"mode"`)
	require.NotContains(t, stopped, `"suspendedAt":0`)
	receiptOnly = false
	handler.State = current
	require.True(t, Suspended(t.Context(), conn, "site"))
	require.False(t, Suspended(t.Context(), conn, "other"))
	reply = request(http.MethodGet, "", 200)
	require.NotContains(t, reply, `"suspendedAt":0`)
	request(http.MethodPost, body, 204)
	require.Equal(t, reply, request(http.MethodGet, "", 200))
	receiptOnly = true
	require.Equal(t, stopped, request(http.MethodGet, "", 200))
	require.Contains(t, stopped, `"operationID":"`+operation+`"`)
	require.Contains(t, stopped, `"recordedProfileSHA256":"`+digest+`"`)
	require.Contains(t, stopped, `"recordedByViewer":true`)
	// The account remains stopped even after profile replacement, including
	// during a feed outage. The original operation is never reassigned.
	handler.State = func() (mcptrust.Status, error) { return mcptrust.Status{}, errors.New("stale") }
	next := strings.Repeat("b", 64)
	tenant := "other"
	handler.SuspensionBinding = func() (mcptrust.Status, error) {
		return mcptrust.Status{AccountID: "site", Tenant: tenant, ProfileSHA256: next}, nil
	}
	request(http.MethodGet, "", 403)
	tenant = "demo"
	proofProfile = next
	rotated := strings.Replace(stopped, `"profileSHA256":"`+digest, `"profileSHA256":"`+next, 1)
	require.Equal(t, rotated, request(http.MethodGet, "", 200))
	receiptOnly = false
	request(http.MethodGet, "", 503)
	revised := strings.Replace(body, digest, next, 1)
	request(http.MethodPost, body, 400)
	request(http.MethodPost, revised, 409)
	operation = uuid.NewString()
	request(http.MethodPost, revised, 409)
	receiptOnly = true
	require.Equal(t, rotated, request(http.MethodGet, "", 200))
	subject = uuid.NewString()
	request(http.MethodGet, "", 403)
	actor = "second"
	require.NoError(t, g.Exec("INSERT INTO public.users VALUES ('second','site','owner',false,false,false)").Error)
	require.NoError(t, g.Exec("INSERT INTO public.authority_bindings VALUES ('second','site',?,'owner',false,false)", subject).Error)
	require.Equal(t, strings.Replace(rotated, `"recordedByViewer":true`, `"recordedByViewer":false`, 1), request(http.MethodGet, "", 200))
	require.True(t, Suspended(t.Context(), conn, "site"))
}
