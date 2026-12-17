// server_test.go|management/internals/modules/mcpapi/server_test.go|rev 4.2.0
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

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	"github.com/bitwisexornot/netbranch/version"
)

//go:embed catalog-review.json
var review []byte

func TestCatalogReview(t *testing.T) {
	if CatalogSHA256() != "0c695f2ee1edf2b232b2a7eef5f3a20e20e20b38a26ebe5e2e7b3cc9977f262b" {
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
	p := &mcptrust.Proof{StateDeadline: func() time.Time { return time.Now().Add(time.Minute) }, UserID: "alice", AccountID: "site", Subject: "sub", ClientID: "client", Mode: 2, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute), Recheck: func(context.Context, string) error { return nil }}
	for _, o := range catalog {
		p.Tools = append(p.Tools, o.Name)
	}
	sort.Strings(p.Tools)
	allow := func(context.Context, *mcptrust.Proof) bool { return true }
	return New(&mockTrust{p}, mux.NewRouter(), Controls{Local: allow, Admit: allow}).(*server), p
}
func rpc(body string) *http.Request {
	var req request
	_ = json.Unmarshal([]byte(body), &req)
	var fields struct {
		Name      string
		URI       string
		Arguments map[string]string
	}
	_ = json.Unmarshal(req.Params, &fields)
	const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"` + Protocol + `","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"guest","version":"1"}}`
	if strings.Contains(body, `"params":{`) {
		body = strings.Replace(body, `"params":{`, `"params":{`+meta+",", 1)
	} else {
		body = strings.Replace(body, `"method":`, `"params":{`+meta+`},"method":`, 1)
	}
	r := httptest.NewRequest("POST", "/api/mcp", strings.NewReader(body))
	r.Header.Set("Mcp-Method", req.Method)
	if req.Method == "resources/read" {
		r.Header.Set("Mcp-Name", fields.URI)
	}
	if fields.Name != "" {
		r.Header.Set("Mcp-Name", fields.Name)
	}
	if fields.Arguments["peer_id"] != "" {
		r.Header.Set("Mcp-Param-Peer-Id", fields.Arguments["peer_id"])
	}
	r.Header.Set("MCP-Protocol-Version", Protocol)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	return r
}
func response(t *testing.T, s *server, r *http.Request, want int) string {
	t.Helper()
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	s.ServeHTTP(w, r)
	if w.Code != want || w.Header().Get("WWW-Authenticate") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, expected %d", w.Code, want)
	}
	return w.Body.String()
}

const discovery = `{"jsonrpc":"2.0","method":"server/discover","id":1}`

func TestMirrors(t *testing.T) {
	s, _ := setup()
	for _, key := range []string{"Mcp-Method", "Mcp-Protocol-Version", "Mcp-Name", "Mcp-Param-Peer-Id"} {
		for _, failure := range []string{"omit", "alter", "repeat"} {
			r := rpc(toolCall("get_peer", `{"peer_id":"p1"}`))
			switch failure {
			case "omit":
				r.Header.Del(key)
			case "alter":
				r.Header.Set(key, "wrong")
			case "repeat":
				r.Header.Add(key, r.Header.Get(key))
			}
			if !strings.Contains(response(t, s, r, 400), "-32020") {
				t.Fatal(key, failure)
			}
		}
	}
	r := rpc(toolCall("get_peer", `{"peer_id":"p1"}`))
	r.Header.Set("Mcp-Name", "=?base64?Z2V0X3BlZXI=?=")
	r.Header.Set("Mcp-Param-Peer-Id", "=?base64?cDE=?=")
	response(t, s, r, 200)
	r = rpc(discovery)
	r.Header.Set("Mcp-Protocol-Version", "1900-01-01")
	r.Body = http.NoBody
	body := strings.NewReader(`{"jsonrpc":"2.0","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01","io.modelcontextprotocol/clientCapabilities":{}}},"id":2}`)
	r.Body = httptest.NewRequest("POST", "/api/mcp", body).Body
	if got := response(t, s, r, 400); !strings.Contains(got, "-32022") || !strings.Contains(got, Protocol) {
		t.Fatal(got)
	}
}

func TestProtocol(t *testing.T) {
	s, p := setup()
	if !KnownTools(p.Tools) {
		t.Fatal("invalid catalog")
	}
	r := rpc(discovery)
	initial := response(t, s, r, 200)
	for _, v := range []string{CatalogSHA256(), `"version":"` + version.NetbranchVersion() + `"`, `"resultType":"complete"`, `"cacheScope":"private"`, `"ttlMs":0`, Protocol, `"resources":{}`, `"prompts":{}`} {
		if !strings.Contains(initial, v) {
			t.Fatal("discovery", v)
		}
	}
	response(t, s, rpc(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), 400)
	for _, bad := range []string{`{}`, `{"jsonrpc":"2.0","method":"ping","id":null}`, `{"jsonrpc":"2.0","method":"ping","id":1,"id":2}`, "[" + discovery + "]", discovery + discovery, "{", `{"jsonrpc":"2.0","method":"ping"}`} {
		response(t, s, rpc(bad), 400)
	}
	response(t, s, rpc(strings.Repeat(" ", maxRequest+1)), 413)
	for _, k := range []string{"Origin", "X-Forwarded-Host", "Mcp-Session-Id", "Cookie", "Forwarded", "X-Real-IP", "Content-Encoding", "MCP-Protocol-Version", "Content-Type", "Accept"} {
		r := rpc(discovery)
		r.Header.Set(k, "bad")
		response(t, s, r, 400)
	}
	r = rpc(discovery)
	r.Method = "GET"
	response(t, s, r, 405)
	r = rpc(discovery)
	r.URL.RawQuery = "tool=unsafe"
	response(t, s, r, 404)
	r = rpc(discovery)
	r.URL.Path = "/api/peers"
	response(t, s, r, 404)
	for _, method := range []string{"ping", "initialize", "tools/write"} {
		if !strings.Contains(response(t, s, rpc(strings.Replace(discovery, "server/discover", method, 1)), 404), "-32601") {
			t.Fatal(method)
		}
	}
	p.Mode = 3
	response(t, s, rpc(discovery), 401)
	p.Mode = 2
	p.Tools = []string{"nonexistent"}
	response(t, s, rpc(discovery), 403)
	p.Tools = []string{"list_groups"}
	s.controls.Admit = func(context.Context, *mcptrust.Proof) bool { return false }
	response(t, s, rpc(discovery), 429)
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
	if !strings.Contains(response(t, s, rpc(toolCall("get_cluster_health", `{}`)), 200), "-32602") {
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
	_, p := setup()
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
			case "arms":
				vals[key] = []byte("2")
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
	if !ValidScope(1, []string{"list_accessible_peers"}) || !ValidScope(2, []string{"list_accessible_peers"}) || !ValidScope(1, []string{"list_peers"}) || ValidScope(3, []string{"list_routes"}) {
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

// Keep an independent inventory of each approved tool's minimum mode. The
// synthetic authenticator deliberately passes excessive scopes to verify
// that the Management dispatcher independently enforces the same ceiling.
func TestToolModes(t *testing.T) {
	minimum := map[string]int{
		"get_peer": 1, "list_peers": 1, "list_accessible_peers": 1, "list_groups": 1, "list_routes": 1, "list_policies": 1,
		"get_cluster_health": 2, "list_management_replicas": 2, "get_issuer_sync_status": 2, "get_withdrawal_status": 2,
		"get_database_replication_status": 2, "get_gateway_health": 2, "get_placement_status": 2, "get_resource_authorization_status": 2,
		"list_expiring_certificates": 2, "get_peer_lease_status": 2, "get_pending_operations": 2, "get_audit_status": 2,
	}
	if len(minimum) != len(catalog) {
		t.Fatal("unreviewed tool")
	}
	for _, op := range catalog {
		minMode, ok := minimum[op.Name]
		if !ok {
			t.Fatal("missing mode review", op.Name)
		}
		for mode := 0; mode <= 4; mode++ {
			t.Run(fmt.Sprintf("%s/%d", op.Name, mode), func(t *testing.T) {
				s, p := setup()
				p.Mode = mode
				p.Tools = []string{op.Name}
				allowed := mode >= minMode && mode <= 2
				if ValidScope(mode, p.Tools) != allowed {
					t.Fatal("enrollment mismatch")
				}
				calls := 0
				args := "{}"
				if minMode == 1 {
					if op.peer() {
						args = `{"peer_id":"p1"}`
					}
					s.router.HandleFunc(op.Path, func(w http.ResponseWriter, r *http.Request) {
						calls++
						if _, ok := ReadIdentity(r); !ok {
							t.Fatal("missing internal identity")
						}
						row := `{"id":"p1","name":"sample","connected":true,"enabled":true,"metric":10,"peers_count":1,"resources_count":0}`
						if op.many() {
							row = "[" + row + "]"
						}
						_, _ = w.Write([]byte(row))
					}).Methods("GET")
				} else {
					s.controls.Observe = func(_ context.Context, _ *mcptrust.Proof, tool string) (map[string]any, int64, int64) {
						if tool != op.Name {
							t.Fatal("wrong observation")
						}
						calls++
						return nil, 1, 0
					}
				}
				status := 200
				if mode < 1 || mode > 2 {
					status = 401
				}
				list := response(t, s, rpc(`{"jsonrpc":"2.0","method":"tools/list","id":1}`), status)
				if strings.Contains(list, `"name":"`+op.Name+`"`) != allowed || calls != 0 {
					t.Fatal("listing mismatch")
				}
				result := response(t, s, rpc(toolCall(op.Name, args)), status)
				if allowed {
					if calls != 1 || !strings.Contains(result, `"isError":false`) {
						t.Fatal("authorized call did not reach its backend")
					}
				} else if calls != 0 || status == 200 && !strings.Contains(result, `"code":-32602`) {
					t.Fatal("unauthorized dispatch")
				}
			})
		}
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	cutoff time.Time
}

func (w *deadlineRecorder) SetWriteDeadline(t time.Time) error { w.cutoff = t; return nil }
func TestResponseCannotOutliveCheckpoint(t *testing.T) {
	s, p := setup()
	cutoff := time.Now().Add(3 * time.Second)
	p.StateDeadline = func() time.Time { return cutoff }
	msg := `{"jsonrpc":"2.0","method":"tools/list","id":1}`
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	s.ServeHTTP(w, rpc(msg))
	if w.Code != 200 || !w.cutoff.Equal(cutoff) {
		t.Fatal("checkpoint did not bound response")
	}
	unbounded := httptest.NewRecorder()
	s.ServeHTTP(unbounded, rpc(msg))
	if unbounded.Code != 503 || unbounded.Body.Len() != 0 {
		t.Fatal("unsupported deadline disclosed data")
	}
	n := 0
	p.Recheck = func(context.Context, string) error {
		n++
		if n > 1 {
			cutoff = time.Now().Add(-time.Second)
		}
		return nil
	}
	w = &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	s.ServeHTTP(w, rpc(msg))
	if w.Code == 200 || w.Body.Len() != 0 {
		t.Fatal("changed cutoff disclosed data")
	}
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

func TestWithdrawalDuringReply(t *testing.T) {
	for _, withdrawn := range []bool{true, false} {
		w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		deadline := time.Now().Add(time.Minute)
		func() {
			defer func() {
				if recover() != http.ErrAbortHandler || !w.Flushed || w.Body.Len() != 8192 || w.Header().Get("Content-Length") != "24000" {
					t.Fatal("continued or completed interrupted reply")
				}
			}()
			protectedReply(w, make([]byte, 24000), deadline, func() time.Time { return deadline }, func() bool {
				deadline = time.Time{}
				return !withdrawn
			})
		}()
	}
}

func TestStrictRESTScalars(t *testing.T) {
	for _, metric := range []string{"null", "-1", "1.5", "9007199254740992", "`bad`"} {
		t.Run(metric, func(t *testing.T) {
			s, p := setup()
			s.router.HandleFunc("/api/routes", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, `[{"id":"r","enabled":true,"metric":%s}]`, metric)
			}).Methods(http.MethodGet)
			o, _ := lookup("list_routes")
			if result, err := s.call(t.Context(), p, o, arguments{Limit: 20}); err == nil || result != nil {
				t.Fatal("unsafe scalar accepted")
			}
		})
	}
}

func TestLateLocalObservationUnavailable(t *testing.T) {
	s, p := setup()
	s.controls.Observe = func(ctx context.Context, _ *mcptrust.Proof, _ string) (map[string]any, int64, int64) {
		<-ctx.Done()
		now := time.Now().Unix()
		return map[string]any{"pending": 0, "ack": 1}, now, now + 5
	}
	o, _ := lookup("get_withdrawal_status")
	result, err := s.call(t.Context(), p, o, arguments{})
	if err != nil || result["status"] != "unavailable" || result["partial"] != true {
		t.Fatal("late source accepted")
	}
}
