// server.go|management/internals/modules/mcpapi/server.go|rev 4.1.0
package mcpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	"github.com/bitwisexornot/netbranch/version"
	"github.com/gorilla/mux"
)

const (
	maxRequest    = 32 << 10
	maxOutput     = 128 << 10
	requestBudget = 5 * time.Second
	pageSize      = 8
)

var errDenied = errors.New("MCP request refused")

type Authenticator interface {
	Authenticate(*http.Request) (*mcptrust.Proof, error)
}

// Controls are mandatory even for protocol negotiation and status reads.
type Controls struct {
	Local     func(context.Context, *mcptrust.Proof) bool
	Admit     func(context.Context, *mcptrust.Proof) bool
	Witnesses *Witnesses
	// Observe returns an explicit unavailable result when values are nil and
	// the timestamp is nonzero. Zero indicates a separately commissioned source.
	Observe func(context.Context, *mcptrust.Proof, string) (map[string]any, int64, int64)
}
type server struct {
	verifier Authenticator
	router   *mux.Router
	controls Controls
}

func New(verifier Authenticator, router *mux.Router, c Controls) http.Handler {
	return &server{verifier: verifier, router: router, controls: c}
}

func validHeaders(h http.Header) bool {
	for _, name := range []string{"Cookie", "Origin", "Forwarded", "X-Real-IP", "Mcp-Session-Id", "Content-Encoding", "X-HTTP-Method-Override"} {
		if len(h.Values(name)) != 0 {
			return false
		}
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
			return false
		}
	}
	typ, params, e := mime.ParseMediaType(h.Get("Content-Type"))
	if len(h.Values("Content-Type")) != 1 || typ != "application/json" || e != nil || len(params) > 1 || len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") {
		return false
	}
	var jsonOK, streamOK bool
	for _, line := range h.Values("Accept") {
		for _, part := range strings.Split(line, ",") {
			kind, opts, err := mime.ParseMediaType(part)
			if err != nil || len(opts) != 0 {
				return false
			}
			jsonOK = jsonOK || kind == "application/json"
			streamOK = streamOK || kind == "text/event-stream"
		}
	}
	return jsonOK && streamOK
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != "/api/mcp" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.IsAbs() || r.URL.Fragment != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		h.Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !validHeaders(r.Header) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if s.verifier == nil || s.controls.Admit == nil || s.controls.Local == nil || s.router == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestBudget)
	defer cancel()
	proof, e := s.verifier.Authenticate(r.WithContext(ctx))
	if e != nil || proof == nil || proof.Mode < 1 || proof.Mode > 2 || proof.Recheck == nil || proof.StateDeadline == nil || len(proof.Tools) == 0 || proof.UserID == "" || proof.AccountID == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	for _, name := range proof.Tools {
		if _, ok := lookup(name); !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	if !s.controls.Admit(ctx, proof) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	until := proof.StateDeadline()
	if proof.ExpiresAt.Before(until) {
		until = proof.ExpiresAt
	}
	bound, stop := context.WithDeadline(ctx, until)
	defer stop()
	check := func(tool string) bool {
		return (tool == "" || slices.Contains(proof.Tools, tool)) && bound.Err() == nil && s.controls.Local(bound, proof) && proof.Recheck(bound, tool) == nil && bound.Err() == nil && time.Now().Before(proof.ExpiresAt)
	}
	if !check("") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	body, e := io.ReadAll(io.LimitReader(r.Body, maxRequest+1))
	if e != nil || len(body) > maxRequest {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	var req request
	if !json.Valid(body) {
		send(w, 400, rpcError(nil, -32700, "Parse error"))
		return
	}
	if transport.Decode(body, &req) != nil || req.Version != "2.0" || req.Method == "" || !validID(req.ID) {
		send(w, 400, rpcError(nil, -32600, "Invalid Request"))
		return
	}
	if len(req.ID) == 0 {
		w.WriteHeader(400)
		return
	}
	if failure := req.bind(r.Header); failure != nil {
		status := http.StatusBadRequest
		if failure["error"].(object)["code"] == -32601 {
			status = http.StatusNotFound
		}
		send(w, status, failure)
		return
	}
	if !supportedMethod(req.Method) {
		send(w, 404, rpcError(req.ID, -32601, "Method not found. Supported MCP version "+Protocol))
		return
	}
	result, tool, freshness := s.execute(bound, proof, req, check)
	// Finish serialization before the last authority check.
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > maxOutput {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !check(tool) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	deadline, _ := bound.Deadline()
	if freshness > 0 && time.Unix(freshness, 0).Before(deadline) {
		deadline = time.Unix(freshness, 0)
	}
	protectedReply(w, raw, deadline, proof.StateDeadline, func() bool { return check(tool) })
}

// A deadline bounds blocked writes. Check authority again between chunks so a
// revoked grant cannot release the rest of a slow reply. An interrupted JSON
// document never satisfies Content-Length. Bytes already delivered are final.
func protectedReply(w http.ResponseWriter, raw []byte, until time.Time, current func() time.Time, authorized func() bool) {
	ctl := http.NewResponseController(w)
	const limit = 8192
	for offset := 0; offset < len(raw); offset += limit {
		if offset > 0 && !authorized() {
			panic(http.ErrAbortHandler)
		}
		if expiry := current(); expiry.Before(until) {
			until = expiry
		}
		if !time.Now().Before(until) || ctl.SetWriteDeadline(until) != nil || !time.Now().Before(until) {
			if offset > 0 {
				panic(http.ErrAbortHandler)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if offset == 0 {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
		}
		part := raw[offset:min(offset+limit, len(raw))]
		if n, err := w.Write(part); err != nil || n != len(part) || ctl.Flush() != nil {
			panic(http.ErrAbortHandler)
		}
	}
}

type request struct {
	Version string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
}

var numericID = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,14})$`)

func validID(raw json.RawMessage) bool {
	var s string
	return len(raw) == 0 || numericID.Match(raw) || (len(raw) <= 256 && json.Unmarshal(raw, &s) == nil && s != "")
}
func emptyParams(raw json.RawMessage) bool {
	var m object
	return len(raw) == 0 || transport.Decode(raw, &m) == nil && len(m) == 0
}

func send(w http.ResponseWriter, status int, value object) {
	raw, e := json.Marshal(value)
	if e != nil || len(raw) > maxOutput {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	emit(w, status, raw)
}
func emit(w http.ResponseWriter, status int, raw []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if n, err := w.Write(raw); err != nil || n != len(raw) {
		panic(http.ErrAbortHandler)
	}
}

func rpcError(id json.RawMessage, code int, message string) object {
	return object{"jsonrpc": "2.0", "id": id, "error": object{"code": code, "message": message}}
}

func supportedMethod(method string) bool {
	switch method {
	case "server/discover", "tools/list", "tools/call", "resources/list", "resources/templates/list", "resources/read", "prompts/list", "prompts/get":
		return true
	default:
		return false
	}
}

type listParams struct {
	Cursor string `json:"cursor,omitempty"`
}
type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

func (s *server) execute(ctx context.Context, p *mcptrust.Proof, r request, check func(string) bool) (object, string, int64) {
	var freshness int64
	invalid := func() object { return rpcError(r.ID, -32602, "Invalid params") }
	var result object
	tool := ""
	switch r.Method {
	case "server/discover":
		if !emptyParams(r.Params) {
			return invalid(), "", 0
		}
		result = object{"supportedVersions": []string{Protocol}, "capabilities": object{"tools": object{}, "resources": object{}, "prompts": object{}}}
	case "resources/list", "resources/templates/list", "resources/read", "prompts/list", "prompts/get":
		var ok bool
		result, tool, freshness, ok = s.auxiliary(ctx, p, r, check)
		if !ok {
			return invalid(), tool, 0
		}
	case "tools/list":
		var list listParams
		if len(r.Params) > 0 && transport.Decode(r.Params, &list) != nil {
			return invalid(), "", 0
		}
		names := make([]string, 0, len(catalog))
		for _, o := range catalog {
			if o.allowed(p.Mode) && slices.Contains(p.Tools, o.Name) {
				names = append(names, o.Name)
			}
		}
		first := 0
		if list.Cursor != "" {
			first = -1
			for i := pageSize; i < len(names); i += pageSize {
				if cursor(p, names, i) == list.Cursor {
					first = i
					break
				}
			}
			if first < 0 {
				return invalid(), "", 0
			}
		}
		end := min(first+pageSize, len(names))
		tools := make([]object, 0, end-first)
		for _, name := range names[first:end] {
			o, _ := lookup(name)
			tools = append(tools, o.descriptor())
		}
		result = object{"tools": tools}
		if end < len(names) {
			result["nextCursor"] = cursor(p, names, end)
		}
	case "tools/call":
		var call callParams
		if transport.Decode(r.Params, &call) != nil {
			return invalid(), "", 0
		}
		o, ok := lookup(call.Name)
		if !ok || !o.allowed(p.Mode) || !slices.Contains(p.Tools, o.Name) {
			return invalid(), "", 0
		}
		args, e := parseArgs(o, call.Arguments)
		if e != nil {
			return invalid(), "", 0
		}
		tool = o.Name
		if !check(tool) {
			return nil, tool, 0
		}
		out, err := s.call(ctx, p, o, args)
		message := "Operation unavailable"
		if err == nil {
			if o.Path == "" && out["status"] == "current" {
				freshness, _ = out["expiresAt"].(int64)
			}
			raw, e := json.Marshal(out)
			if e != nil {
				return rpcError(r.ID, -32603, "Internal error"), tool, 0
			}
			message = string(raw)
		}
		result = object{"content": []object{{"type": "text", "text": message}}, "isError": err != nil}
		if err == nil {
			result["structuredContent"] = out
		}
	default:
		return rpcError(r.ID, -32601, "Method not found"), "", 0
	}
	meta := object{protocolNS + "serverInfo": object{"name": "netbranch", "version": version.NetbranchVersion()}}
	if r.Method == "server/discover" {
		meta["catalog"] = CatalogSHA256()
	}
	result["_meta"] = meta
	result["resultType"] = "complete"
	switch r.Method {
	case "server/discover", "tools/list", "resources/list", "resources/templates/list", "resources/read", "prompts/list":
		result["ttlMs"] = 0
		result["cacheScope"] = "private"
	}
	return object{"jsonrpc": "2.0", "id": r.ID, "result": result}, tool, freshness
}
func cursor(p *mcptrust.Proof, names []string, index int) string {
	return transport.Hash("tools/list", CatalogSHA256(), p.AccountID, p.UserID, p.ClientID, strings.Join(names, ","), names[index])
}

type arguments struct {
	Peer  string `json:"peer_id,omitempty"`
	After string `json:"after,omitempty"`
	Limit int    `json:"limit,omitempty"`
}

func parseArgs(o operation, raw json.RawMessage) (arguments, error) {
	a := arguments{Limit: 20}
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	var fields map[string]json.RawMessage
	if transport.Decode(raw, &fields) != nil || fields == nil {
		return a, errDenied
	}
	for k, v := range fields {
		if bytes.Equal(v, []byte("null")) {
			return a, errDenied
		}
		switch k {
		case "peer_id":
			if !o.peer() || json.Unmarshal(v, &a.Peer) != nil || !idPattern.MatchString(a.Peer) {
				return a, errDenied
			}
		case "after":
			if !o.many() || json.Unmarshal(v, &a.After) != nil || !idPattern.MatchString(a.After) {
				return a, errDenied
			}
		case "limit":
			if !o.many() || json.Unmarshal(v, &a.Limit) != nil || a.Limit < 1 || a.Limit > 50 {
				return a, errDenied
			}
		default:
			return a, errDenied
		}
	}
	if o.peer() && a.Peer == "" {
		return a, errDenied
	}
	return a, nil
}
