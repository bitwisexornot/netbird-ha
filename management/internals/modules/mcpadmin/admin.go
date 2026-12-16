// admin.go|management/internals/modules/mcpadmin/admin.go|rev 4.0.0

// Package mcpadmin exposes an owner-only readout and a deny-only stop.
// It must run behind the Dashboard JWT and write-authority middleware.
package mcpadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/bitwisexornot/netbranch/management/internals/modules/mcpapi"
	"github.com/bitwisexornot/netbranch/management/internals/shared/db"
	nbcontext "github.com/bitwisexornot/netbranch/management/server/context"
	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	"github.com/bitwisexornot/netbranch/shared/auth"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
)

type Handler struct {
	Identity          nbjwt.Profile
	State             func() (mcptrust.Status, error)
	SuspensionBinding func() (mcptrust.Status, error)
	Authority         *db.Conn
}

// Suspended checks the authoritative primary on every operation, including
// final delivery. Missing migration, missing grant and a standby all deny.
func Suspended(ctx context.Context, c *db.Conn, account string) bool {
	if c == nil || account == "" {
		return true
	}
	var stopped bool
	err := c.DB(nil).Statement.ConnPool.QueryRowContext(ctx, `SELECT pg_is_in_recovery() OR
 EXISTS (SELECT FROM public.mcp_suspensions WHERE account_id=$1)`, account).Scan(&stopped)
	return err != nil || stopped || ctx.Err() != nil
}

type confirmation struct {
	Account string `json:"accountID"`
	Profile string `json:"profileSHA256"`
}
type stopReceipt struct {
	confirmation
	Suspended        int64  `json:"suspendedAt"`
	Operation        string `json:"operationID"`
	RecordedProfile  string `json:"recordedProfileSHA256"`
	RecordedByViewer bool   `json:"recordedByViewer"`
}
type summary struct {
	confirmation
	Catalog       string   `json:"catalogSHA256"`
	Mode          int      `json:"mode"`
	Tools         []string `json:"tools"`
	Epoch         int64    `json:"epoch,string"`
	Sequence      int64    `json:"sequence,string"`
	Issued        int64    `json:"issuedAt"`
	Expires       int64    `json:"expiresAt"`
	ProfileExpiry int64    `json:"profileExpiry"`
	LocalStop     bool     `json:"localStop"`
	Suspended     int64    `json:"suspendedAt"`
}

// stopDigest binds the signed, fresh confirmation to a single terminal operation.
// NUL separators are unambiguous for the approved ASCII identifiers.
func stopDigest(account, profile, operation string) string {
	return deployment.SHA([]byte("netbranch/mcp/stop/v1\x00" + account + "\x00" + profile + "\x00" + operation))
}

func validRequest(r *http.Request, p nbjwt.Profile, u auth.UserAuth, now time.Time) bool {
	if headers := r.Header.Values("X-MCP-Stop-Only"); len(headers) > 0 &&
		(r.Method != http.MethodGet || len(headers) != 1 || headers[0] != "1") {
		return false
	}
	if r.URL.Path != "/api/mcp-admin" || r.URL.RawPath != "" || r.URL.IsAbs() || r.URL.ForceQuery || r.URL.RawQuery != "" ||
		u.AuthorityVersion != 2 || u.Audience != nbjwt.DashboardAudience || u.IsChild || u.IsPAT ||
		u.Subject == "" || u.AccountId == "" || u.UserId == "" || p.Issuer == "" || p.Tenant == "" || p.Issuer != u.Issuer ||
		!now.Before(u.ExpiresAt) || u.IssuedAt.IsZero() || u.IssuedAt.After(now) ||
		"https://"+r.Host != p.DashboardOrigin || len(r.Header.Values("Cookie")) != 0 ||
		len(r.Header.Values("Origin")) > 1 || len(r.Header.Values("Origin")) == 1 && r.Header.Get("Origin") != p.DashboardOrigin {
		return false
	}
	switch r.Method {
	case http.MethodGet:
		return r.ContentLength == 0 && len(r.TransferEncoding) == 0
	case http.MethodPost:
		id := r.Header.Get("X-Request-ID")
		op, err := uuid.Parse(id)
		return now.Before(u.IssuedAt.Add(time.Minute)) &&
			err == nil && op.String() == id && op.Version() == 4 && op.Variant() == uuid.RFC4122 &&
			len(r.Header.Values("X-Request-ID")) == 1 && r.Header.Get("Origin") == p.DashboardOrigin &&
			len(r.Header.Values("Content-Type")) == 1 && r.Header.Get("Content-Type") == "application/json" &&
			len(r.Header.Values("Content-Encoding")) == 0 && r.ContentLength > 0 && r.ContentLength <= 512
	default:
		return false
	}
}

var errDenied = errors.New("owner unavailable")

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	u, err := nbcontext.GetUserAuthFromRequest(r)
	if err != nil || !validRequest(r, h.Identity, u, time.Now()) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	stop := r.Method == http.MethodPost
	receiptOnly := r.Header.Get("X-MCP-Stop-Only") == "1"
	w.Header().Add("Vary", "X-MCP-Stop-Only")
	lookup := h.State
	if stop || receiptOnly {
		// Losing the feed must not prevent an owner from recording a
		// permanent stop before delivery resumes. Never use this path
		// to display live status, authorize tools or restore access.
		lookup = h.SuspensionBinding
	}
	if h.Authority == nil || lookup == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	st, err := lookup()
	if err != nil || !deployment.ValidHash(st.ProfileSHA256) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if st.AccountID != u.AccountId || st.Tenant != h.Identity.Tenant {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	value := summary{
		confirmation: confirmation{st.AccountID, st.ProfileSHA256},
		Catalog:      mcpapi.CatalogSHA256(), Mode: st.Mode, Tools: st.Tools, Epoch: st.Epoch, Sequence: st.Sequence,
		Issued: st.IssuedAt, Expires: st.ExpiresAt, ProfileExpiry: st.ProfileExpiry, LocalStop: st.Suspended,
	}
	if stop {
		if u.MCPStopSHA256 != stopDigest(st.AccountID, st.ProfileSHA256, r.Header.Get("X-Request-ID")) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		expected, _ := json.Marshal(value.confirmation)
		got, readErr := io.ReadAll(io.LimitReader(r.Body, 513))
		if readErr != nil || int64(len(got)) != r.ContentLength || !bytes.Equal(got, expected) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	receipt := stopReceipt{confirmation: value.confirmation}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	err = h.Authority.RunInTx(ctx, func(tx *db.Tx) error {
		conn := h.Authority.DB(tx).Statement.ConnPool
		var owner bool
		e := conn.QueryRowContext(ctx, `SELECT EXISTS(
   SELECT FROM public.users u JOIN public.authority_bindings b ON u.id=b.user_id AND u.account_id=b.account_id
   WHERE u.id=$1 AND u.account_id=$2 AND b.subject=$3 AND b.approved_role='owner'
   AND u.role='owner' AND NOT u.blocked AND NOT u.pending_approval AND NOT u.is_service_user
   AND NOT b.disabled AND NOT b.conflicted AND b.fenced_at<$4 AND NOT pg_is_in_recovery() FOR SHARE)`, u.UserId, u.AccountId, u.Subject, u.IssuedAt.Unix()).Scan(&owner)
		if e != nil {
			return e
		}
		if !owner || !validRequest(r, h.Identity, u, time.Now()) {
			return errDenied
		}
		if stop {
			// Retrying never reactivates the account or changes the original receipt.
			_, e = conn.ExecContext(ctx, `INSERT INTO public.mcp_suspensions(account_id,actor,profile_sha256,operation)
     VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, u.AccountId, u.UserId, st.ProfileSHA256, r.Header.Get("X-Request-ID"))
			if e != nil {
				return e
			}
		}
		// The terminal receipt belongs to the original stop, even after a
		// profile rotation. Never attribute it to a later submission.
		return conn.QueryRowContext(ctx, `SELECT COALESCE(floor(extract(epoch FROM max(suspended_at)))::bigint,0),
   COALESCE(max(operation::text),''), COALESCE(max(profile_sha256),''),
   COALESCE(bool_or(actor=$2),false) FROM public.mcp_suspensions WHERE account_id=$1`, u.AccountId, u.UserId).
			Scan(&receipt.Suspended, &receipt.Operation, &receipt.RecordedProfile, &receipt.RecordedByViewer)
	})
	switch {
	case errors.Is(err, errDenied):
		w.WriteHeader(http.StatusForbidden)
	case err != nil || ctx.Err() != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
	case stop && (!receipt.RecordedByViewer || receipt.Operation != r.Header.Get("X-Request-ID") || receipt.RecordedProfile != st.ProfileSHA256):
		w.WriteHeader(http.StatusConflict)
	case stop:
		w.WriteHeader(http.StatusNoContent)
	case receiptOnly:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(receipt)
	default:
		value.Suspended = receipt.Suspended
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
	}
}
