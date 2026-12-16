// auxiliary_test.go|management/internals/modules/mcpapi/auxiliary_test.go|rev 4.1.0
package mcpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	"github.com/gorilla/mux"
)

func TestAuxiliaryScopeAndInputs(t *testing.T) {
	ctx := t.Context()
	p := &mcptrust.Proof{Mode: 1, Tools: []string{"list_peers"}}
	s := &server{}
	run := func(method, raw string) (object, string, bool) {
		t.Helper()
		result, tool, _, ok := s.auxiliary(ctx, p, request{Method: method, Params: json.RawMessage(raw)}, func(name string) bool { return name == "list_peers" })
		return result, tool, ok
	}
	for method, field := range map[string]string{"resources/list": "resources", "resources/templates/list": "resourceTemplates", "prompts/list": "prompts"} {
		result, _, ok := run(method, "{}")
		list, typed := result[field].([]object)
		if !ok || !typed || (field == "resourceTemplates" && len(list) != 0) || (field != "resourceTemplates" && len(list) != 1) {
			t.Fatalf("scope: %s", method)
		}
		for _, bad := range []string{"null", "[]", `{"cursor":"1"}`, `{"_meta":{}}`} {
			if _, _, ok := run(method, bad); ok {
				t.Fatalf("%s accepted %s", method, bad)
			}
		}
	}
	if _, tool, ok := run("prompts/get", `{"name":"diagnose_connectivity","arguments":{}}`); !ok || tool != "list_peers" {
		t.Fatal("authorized prompt denied")
	}
	for _, bad := range []string{`{"name":"review_service_health"}`, `{"name":"inspect_withdrawals"}`, `{"name":"diagnose_connectivity","arguments":{"peer_id":"x"}}`, `{"name":"diagnose_connectivity","arguments":null}`, `{"name":"x","name":"diagnose_connectivity"}`} {
		if _, _, ok := run("prompts/get", bad); ok {
			t.Fatal("unexpected prompt", bad)
		}
	}
	for _, bad := range []string{"https://example.org", "netbranch://operations/health", "netbranch://operations/withdrawals", "netbranch://peers/any", "netbranch://operations/peers?limit=1", "netbranch://operations/peers#extra"} {
		if _, _, ok := run("resources/read", `{"uri":"`+bad+`"}`); ok {
			t.Fatal("unexpected resource", bad)
		}
	}
	for _, id := range []string{"", "..", ".", "/%2f", "p/q", "a?x", "p#frag", "a%2Fb", strings.Repeat("a", 129)} {
		if _, _, _, ok := resolveResource(json.RawMessage(`{"uri":"netbranch://peers/` + id + `"}`)); ok {
			t.Fatal("invalid peer", id)
		}
	}
}

func TestAuxiliaryProjections(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	p := &mcptrust.Proof{Mode: 2, AccountID: "one", UserID: "operator", ExpiresAt: now.Add(time.Minute),
		Tools: []string{"get_cluster_health", "get_peer", "get_withdrawal_status", "list_peers"}, Recheck: func(context.Context, string) error { return nil }}
	called := 0
	s := &server{router: mux.NewRouter(), controls: Controls{
		Local: func(context.Context, *mcptrust.Proof) bool { return true },
		Observe: func(_ context.Context, _ *mcptrust.Proof, name string) (object, int64, int64) {
			called++
			vals := object{"ready": true, "arms": 2}
			if name == "get_withdrawal_status" {
				vals = object{"pending": 1, "ack": 12}
			}
			return vals, now.Unix(), now.Unix() + 15
		}}}
	for _, path := range []string{"/api/peers", "/api/peers/{peerId}"} {
		s.router.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			user, ok := ReadIdentity(r)
			if !ok || user.AccountId != "one" || user.UserId != "operator" {
				t.Fatal("unverified read")
			}
			called++
			row := object{"id": "p1", "name": "unit", "connected": true, "secret": "private"}
			var response any = row
			if path == "/api/peers" {
				response = []object{row}
			}
			w.WriteHeader(http.StatusOK)
			if err := json.NewEncoder(w).Encode(response); err != nil {
				t.Fatal(err)
			}
		}).Methods(http.MethodGet)
	}
	for uri, name := range map[string]string{"netbranch://peers/p1": "get_peer", "netbranch://operations/peers": "list_peers", "netbranch://operations/health": "get_cluster_health", "netbranch://operations/withdrawals": "get_withdrawal_status"} {
		req := request{Method: "resources/read", Params: json.RawMessage(`{"uri":"` + uri + `"}`)}
		count := called
		if _, _, _, ok := s.auxiliary(ctx, p, req, func(string) bool { return false }); ok || called != count {
			t.Fatal("authorization skipped")
		}
		v, tool, expiry, ok := s.auxiliary(ctx, p, req, func(tool string) bool { return tool == name })
		if !ok || tool != name || called != count+1 {
			t.Fatalf("dispatch %s", uri)
		}
		part := v["contents"].([]object)[0]
		body := part["text"].(string)
		if part["uri"] != uri || part["mimeType"] != "application/json" || !json.Valid([]byte(body)) || strings.Contains(body, "private") {
			t.Fatal("projection", uri)
		}
		if name == "get_cluster_health" || name == "get_withdrawal_status" {
			if expiry != now.Unix()+15 || !strings.Contains(body, `"status":"current"`) {
				t.Fatal("freshness", uri)
			}
		} else if expiry != 0 || !strings.Contains(body, `"id":"p1"`) {
			t.Fatal("peer projection", uri)
		}
	}
}
