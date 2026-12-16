// dispatch.go|management/internals/modules/mcpapi/dispatch.go|rev 3.0.0
package mcpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/netbirdio/netbird/management/server/issuerstate/transport"
	"github.com/netbirdio/netbird/management/server/mcptrust"
	"github.com/netbirdio/netbird/shared/auth"
)

// An internal capability exists only during replay against the pinned GET.
// No transport header or external request context can construct this key.
type replayKey struct{}
type replay struct {
	path      string
	principal auth.UserAuth
	current   func() bool
}

// ReadIdentity accepts only a fresh, internally constructed, fixed GET. The
// Dashboard middleware authenticates all external requests independently.
func ReadIdentity(r *http.Request) (auth.UserAuth, bool) {
	a, ok := r.Context().Value(replayKey{}).(replay)
	if !ok || r.Method != "GET" || r.URL.Path != a.path || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.IsAbs() || r.Header.Get("Authorization") != "" || !a.current() {
		return auth.UserAuth{}, false
	}
	return a.principal, true
}

type boundedResponse struct {
	header http.Header
	status int
	large  bool
	body   bytes.Buffer
}

func (w *boundedResponse) Header() http.Header { return w.header }
func (w *boundedResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *boundedResponse) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if w.large || len(b) > (4<<20)-w.body.Len() {
		w.large = true
		return 0, errDenied
	}
	return w.body.Write(b)
}

func (s *server) call(ctx context.Context, p *mcptrust.Proof, o operation, a arguments) (result object, err error) {
	if o.Path == "" {
		if observe := s.controls.Observe; observe != nil {
			values, at, expiry := observe(ctx, p, o.Name)
			if at != 0 || values != nil {
				out := unavailable()
				out["source"] = "management-authority"
				switch o.Name {
				case "get_issuer_sync_status", "get_withdrawal_status":
					out["scope"] = "cli-stream"
				case "get_database_replication_status":
					out["scope"] = "synchronous-replica"
				case "get_placement_status":
					out["source"] = "local-placement-witness"
					out["scope"] = "local-arm"
				}
				if values == nil {
					return out, nil
				}
				raw, e := json.Marshal(values)
				var fields map[string]json.RawMessage
				if e != nil || len(raw) > 2048 || transport.Decode(raw, &fields) != nil {
					return out, nil
				}
				return projectSample(out, o, sample{at, expiry, fields}, time.Now().Unix(), true), nil
			}
		}
		return observation(s.controls.ObservationsFile, p, o, time.Now().Unix()), nil
	}
	path := strings.Replace(o.Path, "{peerId}", a.Peer, 1)
	current := func() bool {
		return ctx.Err() == nil && s.controls.Local(ctx, p) && p.Recheck(ctx, o.Name) == nil && time.Now().Before(p.ExpiresAt)
	}
	principal := auth.UserAuth{AccountId: p.AccountID, UserId: p.UserID, Subject: p.Subject, ExpiresAt: p.ExpiresAt, IssuedAt: p.IssuedAt}
	sub, err := http.NewRequestWithContext(context.WithValue(ctx, replayKey{}, replay{path, principal, current}), "GET", path, http.NoBody)
	if err != nil {
		return nil, errDenied
	}
	sub.Header.Set("Accept", "application/json")
	var match mux.RouteMatch
	if !s.router.Match(sub, &match) || match.Route == nil {
		return nil, errDenied
	}
	template, err := match.Route.GetPathTemplate()
	if err != nil || template != o.Path {
		return nil, errDenied
	}
	rec := &boundedResponse{header: http.Header{}}
	// Skip leaking panic messages, raw API errors and private response fields.
	defer func() {
		if recover() != nil {
			result = nil
			err = errDenied
		}
	}()
	s.router.ServeHTTP(rec, sub)
	if rec.large || rec.status != 200 || ctx.Err() != nil {
		return nil, errDenied
	}
	var rows []map[string]json.RawMessage
	if !o.many() {
		var row map[string]json.RawMessage
		if json.Unmarshal(rec.body.Bytes(), &row) != nil {
			return nil, errDenied
		}
		rows = append(rows, row)
	} else if json.Unmarshal(rec.body.Bytes(), &rows) != nil || rows == nil {
		return nil, errDenied
	}
	items := make([]object, 0, min(50, len(rows)))
	seen := map[string]bool{}
	for _, row := range rows {
		projected := object{}
		for _, field := range strings.Split(o.Projection, ",") {
			var value any
			if json.Unmarshal(row[field], &value) != nil {
				return nil, errDenied
			}
			switch field {
			case "name", "id":
				label, ok := value.(string)
				if !ok || len(label) > 512 {
					return nil, errDenied
				}
			case "enabled", "connected":
				if _, ok := value.(bool); !ok {
					return nil, errDenied
				}
			default:
				if _, ok := value.(float64); !ok {
					return nil, errDenied
				}
			}
			projected[field] = value
		}
		id := projected["id"].(string)
		if !idPattern.MatchString(id) || seen[id] {
			return nil, errDenied
		}
		seen[id] = true
		if !o.many() {
			if a.Peer != id {
				return nil, errDenied
			}
			return projected, nil
		}
		if id > a.After {
			items = append(items, projected)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i]["id"].(string) < items[j]["id"].(string) })
	out := object{"items": items}
	if len(items) > a.Limit {
		out["items"] = items[:a.Limit]
		out["nextAfter"] = items[a.Limit-1]["id"]
	}
	return out, nil
}

// An independently administered observer writes an atomic, private snapshot
// after verifying its source. Responses never include arbitrary source labels.
type snapshot struct {
	Version int               `json:"version"`
	Account string            `json:"accountID"`
	User    string            `json:"userID"`
	Catalog string            `json:"catalog"`
	Samples map[string]sample `json:"samples"`
}
type sample struct {
	ObservedAt int64                      `json:"observedAt"`
	ExpiresAt  int64                      `json:"expiresAt"`
	Values     map[string]json.RawMessage `json:"values"`
}

func unavailable() object {
	return object{"status": "unavailable", "scope": "enrolled-principal", "source": "commissioned-observer", "observedAt": nil, "expiresAt": nil, "partial": true}
}
func observation(path string, p *mcptrust.Proof, o operation, now int64) object {
	out := unavailable()
	data, e := transport.ReadFile(path, true)
	var doc snapshot
	if e != nil || len(data) > 64<<10 || transport.Decode(data, &doc) != nil || doc.Account != p.AccountID || doc.User != p.UserID || doc.Version != 1 || doc.Catalog != CatalogSHA256() {
		return out
	}
	for key := range doc.Samples {
		if op, ok := lookup(key); !ok || op.Path != "" {
			return out
		}
	}
	return projectSample(out, o, doc.Samples[o.Name], now, false)
}
func projectSample(out object, o operation, s sample, now int64, partial bool) object {
	if s.ObservedAt <= 0 || s.ObservedAt > now || s.ExpiresAt <= s.ObservedAt || s.ExpiresAt-s.ObservedAt > 15 {
		return out
	}
	out["observedAt"] = s.ObservedAt
	out["expiresAt"] = s.ExpiresAt
	if s.ExpiresAt <= now {
		out["status"] = "stale"
		return out
	}
	fields := strings.Split(o.Projection, ",")
	if len(s.Values) != len(fields) {
		return out
	}
	vals := object{}
	for _, field := range fields {
		switch field {
		case "ready", "readyA", "readyB", "eligible", "draining", "continuous":
			var b bool
			if transport.Decode(s.Values[field], &b) != nil {
				return out
			}
			vals[field] = b
		default:
			var n int64
			if transport.Decode(s.Values[field], &n) != nil || n < 0 || n > 1<<53-1 {
				return out
			}
			vals[field] = n
		}
	}
	if (o.Name == "get_gateway_health" && vals["eligible"] == true && vals["draining"] == true) ||
		(o.Name == "get_placement_status" && (s.ExpiresAt-s.ObservedAt > 5 || vals["expiresAt"] != s.ExpiresAt)) {
		return out
	}
	out["status"] = "current"
	out["partial"] = partial
	out["values"] = vals
	return out
}
