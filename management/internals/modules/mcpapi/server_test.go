// server_test.go|management/internals/modules/mcpapi/server_test.go|rev 3.0.0
package mcpapi

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/server/mcptrust"
)

//go:embed catalog-review.json
var review []byte

func TestCatalogReview(t *testing.T) {
	if CatalogSHA256() != "bc40a7bd97000f1f8e62f0ba6451beb42749a40a73fbbf6f665d44b5e70c208c" {
		t.Fatal("catalog drift")
	}
	var doc struct {
		Operations []struct {
			OldName, Kind, Method, Route, Decision, Test string
			TimeoutMS, MaxMode, MinMode                  int
			Allowlist                                    []string
			Schema                                       struct{ MCPInput json.RawMessage }
		}
	}
	if json.Unmarshal(review, &doc) != nil || len(doc.Operations) != 75 {
		t.Fatal("missing ledger")
	}
	counts := map[string]int{}
	names := map[string]bool{}
	enabled := 0
	for _, row := range doc.Operations {
		counts[row.Kind]++
		t.Run(row.OldName, func(t *testing.T) {
			if row.Test != t.Name() || names[row.OldName] {
				t.Fatal("missing traceability")
			}
			names[row.OldName] = true
			o, ok := lookup(row.OldName)
			if !ok {
				if len(row.Allowlist) != 0 || row.Decision != "deny" || row.MaxMode != 0 || row.TimeoutMS != 0 {
					t.Fatal("missing denial")
				}
				return
			}
			enabled++
			want, _ := json.Marshal(o.descriptor()["inputSchema"])
			var input any
			if json.Unmarshal(row.Schema.MCPInput, &input) != nil {
				t.Fatal("schema")
			}
			have, _ := json.Marshal(input)
			if row.Method != "GET" || row.Decision != "projected read" || row.Route != o.Path || strings.Join(row.Allowlist, ",") != o.Projection || row.MaxMode != 2 || o.allowed(1) != (row.MinMode == 1) || row.TimeoutMS != 5000 || string(want) != string(have) {
				t.Fatal("operation drift")
			}
		})
	}
	if !reflect.DeepEqual(counts, map[string]int{"read": 33, "create": 13, "update": 15, "remove": 14}) || enabled != 6 || len(catalog) != 18 {
		t.Fatal(counts, enabled)
	}
	for _, bad := range [][]string{nil, {}, {"get_unknown"}, {"get_peer", "get_peer"}, {"list_peers", "get_peer"}} {
		if KnownTools(bad) {
			t.Fatal("invalid profile", bad)
		}
	}
}

type mockTrust struct{ proof *mcptrust.Proof }

func (v *mockTrust) Authenticate(*http.Request) (*mcptrust.Proof, error) { return v.proof, nil }

func setup() (*server, *mcptrust.Proof) {
	p := &mcptrust.Proof{UserID: "alice", AccountID: "site", Subject: "sub", ClientID: "client", Mode: 2, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute), Recheck: func(context.Context, string) error { return nil }}
	for _, o := range catalog {
		p.Tools = append(p.Tools, o.Name)
	}
	sort.Strings(p.Tools)
	allow := func(context.Context, *mcptrust.Proof) bool { return true }
	return New(&mockTrust{p}, mux.NewRouter(), Controls{Local: allow, Admit: allow}).(*server), p
}
func rpc(body string) *http.Request {
	r := httptest.NewRequest("POST", "/api/mcp", strings.NewReader(body))
	r.Header.Set("MCP-Protocol-Version", Protocol)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	return r
}
func response(t *testing.T, s *server, r *http.Request, want int) string {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != want || w.Header().Get("WWW-Authenticate") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, expected %d", w.Code, want)
	}
	return w.Body.String()
}

const ping = `{"jsonrpc":"2.0","method":"ping","id":1}`

func TestProtocol(t *testing.T) {
	s, p := setup()
	if !KnownTools(p.Tools) {
		t.Fatal("invalid catalog")
	}
	r := rpc(`{"jsonrpc":"2.0","id":"id","method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}`)
	r.Header.Del("MCP-Protocol-Version")
	if !strings.Contains(response(t, s, r, 200), CatalogSHA256()) {
		t.Fatal("initialize")
	}
	response(t, s, rpc(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), 202)
	response(t, s, rpc(ping), 200)
	for _, bad := range []string{`{}`, `{"jsonrpc":"2.0","method":"ping","id":null}`, `{"jsonrpc":"2.0","method":"ping","id":1,"id":2}`, "[" + ping + "]", ping + ping, "{", `{"jsonrpc":"2.0","method":"ping"}`} {
		response(t, s, rpc(bad), 400)
	}
	response(t, s, rpc(strings.Repeat(" ", maxRequest+1)), 413)
	for _, k := range []string{"Origin", "X-Forwarded-Host", "Mcp-Session-Id", "Cookie", "Forwarded", "X-Real-IP", "Content-Encoding", "MCP-Protocol-Version", "Content-Type", "Accept"} {
		r := rpc(ping)
		r.Header.Set(k, "bad")
		response(t, s, r, 400)
	}
	r = rpc(ping)
	r.Method = "GET"
	response(t, s, r, 405)
	r = rpc(ping)
	r.URL.RawQuery = "tool=unsafe"
	response(t, s, r, 404)
	r = rpc(ping)
	r.URL.Path = "/api/peers"
	response(t, s, r, 404)
	for _, method := range []string{"prompts/list", "resources/read", "tools/write"} {
		if !strings.Contains(response(t, s, rpc(strings.Replace(ping, "ping", method, 1)), 200), "-32601") {
			t.Fatal(method)
		}
	}
	p.Mode = 3
	response(t, s, rpc(ping), 401)
	p.Mode = 2
	p.Tools = []string{"nonexistent"}
	response(t, s, rpc(ping), 403)
	p.Tools = []string{"list_groups"}
	s.controls.Admit = func(context.Context, *mcptrust.Proof) bool { return false }
	response(t, s, rpc(ping), 429)
}

func TestListingAndScope(t *testing.T) {
	s, p := setup()
	seen := map[string]bool{}
	cursor := ""
	for n := 0; n < 3; n++ {
		body := fmt.Sprintf(`{"jsonrpc":"2.0","method":"tools/list","params":{"cursor":%q},"id":"id"}`, cursor)
		var resp struct {
			Result struct {
				Tools      []struct{ Name string }
				NextCursor string
			}
		}
		if err := json.Unmarshal([]byte(response(t, s, rpc(body), 200)), &resp); err != nil || len(resp.Result.Tools) > 8 {
			t.Fatal(err)
		}
		for _, tool := range resp.Result.Tools {
			if seen[tool.Name] {
				t.Fatal("duplicate")
			}
			seen[tool.Name] = true
		}
		cursor = resp.Result.NextCursor
		if n == 0 {
			p.AccountID = "other"
			if !strings.Contains(response(t, s, rpc(strings.Replace(body, `""`, fmt.Sprintf("%q", cursor), 1)), 200), "-32602") {
				t.Fatal("cursor crossed scope")
			}
			p.AccountID = "site"
		}
	}
	if len(seen) != 18 || cursor != "" {
		t.Fatal("incomplete inventory")
	}
	p.Mode = 1
	if !strings.Contains(response(t, s, rpc(toolCall("list_accessible_peers", `{"peer_id":"one"}`)), 200), "-32602") {
		t.Fatal("mode leak")
	}
	p.Tools = []string{"list_routes"}
	result := response(t, s, rpc(`{"jsonrpc":"2.0","method":"tools/list","id":1}`), 200)
	if strings.Contains(result, "list_peers") || !strings.Contains(result, "list_routes") {
		t.Fatal("tool scope")
	}
}

func toolCall(tool, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":%q,"arguments":%s},"id":2}`, tool, args)
}
func TestDispatch(t *testing.T) {
	for _, o := range catalog {
		if o.Path == "" {
			continue
		}
		t.Run(o.Name, func(t *testing.T) {
			s, p := setup()
			revoked := false
			p.Recheck = func(ctx context.Context, tool string) error {
				if revoked {
					return errDenied
				}
				return nil
			}
			args := "{}"
			if o.peer() {
				args = `{"peer_id":"p1"}`
			}
			row := `{"id":"p1","name":"untrusted","connected":true,"enabled":false,"metric":11,"resources_count":1,"peers_count":2,"secret":"must-drop"}`
			if o.many() {
				row = "[" + strings.Replace(row, "p1", "p2", 1) + "," + row + "]"
			}
			var trigger bool
			called := 0
			s.router.PathPrefix("/api").Subrouter().HandleFunc(strings.TrimPrefix(o.Path, "/api"), func(w http.ResponseWriter, r *http.Request) {
				called++
				u, ok := ReadIdentity(r)
				if !ok || u.AccountId != "site" || u.UserId != "alice" || r.Header.Get("Authorization") != "" {
					t.Fatal("identity replay")
				}
				_, _ = w.Write([]byte(row))
				revoked = trigger
			}).Methods("GET")
			result := response(t, s, rpc(toolCall(o.Name, args)), 200)
			if !strings.Contains(result, "p1") || strings.Contains(result, "must-drop") || called != 1 {
				t.Fatal("wrong projection", result)
			}
			if o.many() {
				page := `{"limit":1}`
				if o.peer() {
					page = `{"peer_id":"p1","limit":1}`
				}
				short := response(t, s, rpc(toolCall(o.Name, page)), 200)
				if strings.Contains(short, "p2") || !strings.Contains(short, "nextAfter") {
					t.Fatal("pagination")
				}
			}
			trigger = true
			if result := response(t, s, rpc(toolCall(o.Name, args)), 403); result != "" {
				t.Fatal("revoked data escaped")
			}
		})
	}
}
func TestAmbiguousArguments(t *testing.T) {
	s, _ := setup()
	for _, args := range []string{`{}`, `{"peer_id":"."}`, `{"peer_id":"%2f"}`, `{"peer_id":"foo?bar"}`, `{"peer_id":"a/../b"}`, `{"peer_id":"x","limit":2}`, `{"Peer_id":"a"}`, `{"peer_id":"x","account":"other"}`} {
		if !strings.Contains(response(t, s, rpc(toolCall("get_peer", args)), 200), "-32602") {
			t.Fatal(args)
		}
	}
	for _, args := range []string{`{"after":"."}`, `{"after":null}`, `{"limit":0}`, `{"limit":51}`, `{"limit":1.0}`, `{"query":"*"}`} {
		if !strings.Contains(response(t, s, rpc(toolCall("list_peers", args)), 200), "-32602") {
			t.Fatal(args)
		}
	}
}

func TestCommissionedObservations(t *testing.T) {
	base, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "observations-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "source")
	s, p := setup()
	s.controls.ObservationsFile = path
	now := time.Now().Unix()
	doc := snapshot{1, p.AccountID, p.UserID, CatalogSHA256(), map[string]sample{}}
	for _, o := range catalog {
		if o.Path != "" {
			continue
		}
		vals := map[string]json.RawMessage{}
		for _, key := range strings.Split(o.Projection, ",") {
			switch key {
			case "ready", "readyA", "readyB", "eligible", "continuous":
				vals[key] = []byte("true")
			case "draining":
				vals[key] = []byte("false")
			case "expiresAt":
				vals[key] = []byte(fmt.Sprint(now + 5))
			default:
				vals[key] = []byte("1")
			}
		}
		doc.Samples[o.Name] = sample{now, now + 5, vals}
	}
	write := func() {
		b, e := json.Marshal(doc)
		if e != nil || os.WriteFile(path, b, 0600) != nil {
			t.Fatal("snapshot write")
		}
	}
	write()
	for _, o := range catalog {
		if o.Path != "" {
			continue
		}
		t.Run(o.Name, func(t *testing.T) {
			if observation(path, p, o, now)["status"] != "current" || observation(path, p, o, now+5)["status"] != "stale" {
				t.Fatal("witness validity")
			}
			p.AccountID = "other"
			if observation(path, p, o, now)["status"] != "unavailable" {
				t.Fatal("cross-account data")
			}
			p.AccountID = "site"
			doc.Samples[o.Name].Values["secret"] = []byte("1")
			write()
			if observation(path, p, o, now)["status"] != "unavailable" {
				t.Fatal("unsafe projection")
			}
			delete(doc.Samples[o.Name].Values, "secret")
			write()
		})
	}
}

func TestLiveObservationAndNoFallback(t *testing.T) {
	s, p := setup()
	now := time.Now().Unix()
	o, _ := lookup("get_withdrawal_status")
	for _, tc := range []struct {
		values     map[string]any
		at, expiry int64
		want       string
	}{
		{object{"pending": 0, "ack": 2}, now, now + 10, "current"},
		{object{"pending": 0, "ack": 2}, now - 12, now - 2, "stale"},
		{object{"pending": 0, "ack": 2, "private": "secret"}, now, now + 10, "unavailable"},
		{object{"pending": 0, "ack": -1}, now, now + 10, "unavailable"},
		{nil, 1, 0, "unavailable"},
	} {
		s.controls.Observe = func(context.Context, *mcptrust.Proof, string) (map[string]any, int64, int64) {
			return tc.values, tc.at, tc.expiry
		}
		result, e := s.call(t.Context(), p, o, arguments{})
		if e != nil || result["status"] != tc.want || result["partial"] != true || result["source"] != "management-authority" || result["scope"] != "cli-stream" {
			t.Fatal("unexpected authority result")
		}
		if _, present := result["values"]; present != (tc.want == "current") {
			t.Fatal("invalid observation disclosed")
		}
	}
}

func TestOversizeAndUnauthorized(t *testing.T) {
	s, p := setup()
	s.router.HandleFunc("/api/peers", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(make([]byte, (4<<20)+1)) }).Methods("GET")
	result := response(t, s, rpc(toolCall("list_peers", "{}")), 200)
	if !strings.Contains(result, `"isError":true`) || len(result) > 512 {
		t.Fatal("REST response limit")
	}
	for _, o := range catalog {
		if o.Path != "" {
			continue
		}
		if observation("", p, o, time.Now().Unix())["status"] != "unavailable" {
			t.Fatal("missing witness")
		}
		p.Tools = []string{"list_peers"}
		if !strings.Contains(response(t, s, rpc(toolCall(o.Name, "{}")), 200), "-32602") {
			t.Fatal("unapproved observation")
		}
	}
}

func TestModeAndDeliveryWindow(t *testing.T) {
	if ValidScope(1, []string{"list_accessible_peers"}) || !ValidScope(2, []string{"list_accessible_peers"}) || !ValidScope(1, []string{"list_peers"}) || ValidScope(3, []string{"list_routes"}) {
		t.Fatal("mode ceiling")
	}
	s, p := setup()
	now := time.Now().Unix()
	s.controls.Observe = func(context.Context, *mcptrust.Proof, string) (map[string]any, int64, int64) {
		return object{"pending": 1, "ack": 2}, now, now + 10
	}
	msg := request{Version: "2.0", Method: "tools/call", Params: []byte(`{"name":"get_withdrawal_status","arguments":{}}`), ID: []byte("1")}
	_, tool, deadline := s.execute(t.Context(), p, msg, func(string) bool { return true })
	if tool != "get_withdrawal_status" || deadline != now+10 {
		t.Fatal("observation deadline lost")
	}
}
