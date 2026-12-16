// binding.go|management/internals/modules/mcpapi/binding.go|rev 4.1.0
package mcpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

const protocolNS = "io.modelcontextprotocol/"

// matchMirror validates a single HTTP mirror against the authoritative body.
// Opaque peer identifiers can never select an alternate route or principal.
func matchMirror(h http.Header, key, expected string, required bool) bool {
	values := h.Values(key)
	if !required {
		return len(values) == 0
	}
	if len(values) != 1 || expected == "" {
		return false
	}
	v := values[0]
	if strings.HasPrefix(v, "=?base64?") && strings.HasSuffix(v, "?=") {
		raw := strings.TrimSuffix(strings.TrimPrefix(v, "=?base64?"), "?=")
		b, err := base64.StdEncoding.Strict().DecodeString(raw)
		return err == nil && base64.StdEncoding.EncodeToString(b) == raw && utf8.Valid(b) && string(b) == expected
	}
	if strings.TrimSpace(v) != v || strings.IndexFunc(v, func(r rune) bool { return r < 32 || r > 126 }) != -1 {
		return false
	}
	return v == expected
}

func textValue(b json.RawMessage) string {
	var value string
	if json.Unmarshal(b, &value) != nil {
		return ""
	}
	return value
}

// Strip only the common metadata. Method decoders still reject unknown,
// duplicate or mis-cased parameters, and preserve JSON number spelling.
func (r *request) bind(h http.Header) object {
	var fields, meta map[string]json.RawMessage
	invalid := func() object { return rpcError(r.ID, -32602, "Invalid params") }
	mismatch := func() object { return rpcError(r.ID, -32020, "Header mismatch") }
	if transport.Decode(r.Params, &fields) != nil || transport.Decode(fields["_meta"], &meta) != nil || meta == nil {
		if r.Method == "initialize" {
			return rpcError(r.ID, -32601, "Use server/discover with "+Protocol)
		}
		return invalid()
	}
	requested := textValue(meta[protocolNS+"protocolVersion"])
	if requested == "" || len(requested) > 64 || !singleHeader(h, "Mcp-Protocol-Version", requested) || !singleHeader(h, "Mcp-Method", r.Method) {
		return mismatch()
	}
	if requested != Protocol {
		err := rpcError(r.ID, -32022, "Unsupported protocol version")
		err["error"].(object)["data"] = object{"supported": []string{Protocol}, "requested": requested}
		return err
	}
	var caps object
	if transport.Decode(meta[protocolNS+"clientCapabilities"], &caps) != nil || caps == nil {
		return invalid()
	}
	if info, ok := meta[protocolNS+"clientInfo"]; ok {
		var client map[string]json.RawMessage
		if transport.Decode(info, &client) != nil || textValue(client["name"]) == "" || textValue(client["version"]) == "" {
			return invalid()
		}
	}
	var name, peer string
	switch r.Method {
	case "tools/call", "prompts/get":
		name = textValue(fields["name"])
	case "resources/read":
		name = textValue(fields["uri"])
	}
	if !matchMirror(h, "Mcp-Name", name, r.Method == "tools/call" || r.Method == "prompts/get" || r.Method == "resources/read") {
		return mismatch()
	}
	if r.Method == "tools/call" {
		if op, ok := lookup(name); ok && op.peer() {
			var args map[string]json.RawMessage
			if data, ok := fields["arguments"]; ok && transport.Decode(data, &args) != nil {
				return invalid()
			}
			if raw, ok := args["peer_id"]; ok {
				peer = textValue(raw)
				if peer == "" {
					return invalid()
				}
			}
		}
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "mcp-param-") && !strings.EqualFold(k, "Mcp-Param-Peer-Id") {
			return mismatch()
		}
	}
	if !matchMirror(h, "Mcp-Param-Peer-Id", peer, peer != "") {
		return mismatch()
	}
	delete(fields, "_meta")
	var err error
	r.Params, err = json.Marshal(fields)
	if err != nil {
		return invalid()
	}
	return nil
}
func singleHeader(h http.Header, key, value string) bool {
	values := h.Values(key)
	return len(values) == 1 && values[0] == value
}
