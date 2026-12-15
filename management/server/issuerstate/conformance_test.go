// conformance_test.go|management/server/issuerstate/conformance_test.go|rev 2.0.0

package issuerstate

import (
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"os"
	"testing"

	"github.com/netbirdio/netbird/management/server/issuerstate/transport"
)

var transcript = flag.String("issuer-conformance", "", "external independent signed conformance transcript (test only)")

// The issuer fixture, credentials and producer implementation stay outside
// this repository. Exercise production verification with the exact wire bytes.
func TestExternalTranscript(t *testing.T) {
	if *transcript == "" {
		t.Skip("requires independent conformance transcript")
	}
	var v struct {
		Version   int      `json:"version"`
		Public    string   `json:"public_key_hex"`
		ID        string   `json:"key_sha256"`
		Time      int64    `json:"virtual_time_ms"`
		Leaf      string   `json:"consumer_leaf_sha256"`
		JTI       string   `json:"synthetic_jti"`
		Path      string   `json:"path"`
		Input     string   `json:"request_utf8"`
		Output    string   `json:"response_utf8"`
		Message   string   `json:"signed_ascii"`
		Sig       string   `json:"signature_base64url"`
		Expected  string   `json:"expected"`
		Negatives []string `json:"negative_cases"`
	}
	src, e := os.ReadFile(*transcript)
	if e != nil || transport.Decode(src, &v) != nil || v.Version != 1 || !validUUID(v.JTI) || v.Path != "/private/v1/poll" {
		t.Fatal("invalid independent fixture")
	}
	pk, e := hex.DecodeString(v.Public)
	in, out := []byte(v.Input), []byte(v.Output)
	if e != nil || len(pk) != ed25519.PublicKeySize || transport.SHA256(pk) != v.ID || len(in) < 2 || len(out) < 2 || in[len(in)-1] != '\n' || out[len(out)-1] != '\n' || !transport.Verify(pk, v.Path, v.Leaf, in, out, v.Sig) {
		t.Fatal("signed poll proof")
	}
	if transport.Verify(pk, v.Path, Zero, in, out, v.Sig) || transport.Verify(pk, v.Path, v.Leaf, in[:len(in)-1], out, v.Sig) || transport.Verify(pk, v.Path, v.Leaf, in, out[:len(out)-1], v.Sig) {
		t.Fatal("transcript substitution")
	}
	var ask struct {
		Scope
		Params struct {
			cursor
			Limit int `json:"limit"`
		} `json:"params"`
	}
	var got struct {
		Scope
		Checkpoint Checkpoint `json:"checkpoint"`
		Events     []Event    `json:"events"`
	}
	if transport.Decode(in, &ask) != nil || transport.Decode(out, &got) != nil || !ask.Scope.valid() || ask.Scope != got.Scope || ask.Params.Limit != 64 || ask.Params.cursor != (cursor{0, Zero}) || len(got.Events) != 1 {
		t.Fatal("response scope")
	}
	cp := got.Checkpoint
	if !cp.valid(v.Time, 100) || cp.valid(cp.Issued-1, 0) || cp.valid(cp.Expires, 0) {
		t.Fatal("virtual time")
	}
	if _, e := advance(got.Scope, cp, ask.Params.cursor, got.Events); e != nil {
		t.Fatal(e)
	}
	ev := got.Events[0]
	if ev.Scope != "generation" || ev.Reason != "bearer_retired" || ev.Target != transport.Hash("netbird-ha/v1", "token", got.Issuer, got.Audience, v.JTI) {
		t.Fatal("wrong withdrawal")
	}
	if _, e := advance(got.Scope, cp, cursor{1, cp.Digest}, got.Events); e == nil {
		t.Fatal("duplicate cursor")
	}
}
