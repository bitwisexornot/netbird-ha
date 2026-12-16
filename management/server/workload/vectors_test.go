// vectors_test.go|management/server/workload/vectors_test.go|rev 2.0.0
package workload

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"os"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

var input = flag.String("private-v2-vectors", "", "offline signed synthetic issuer transcript bundle")
var output = flag.String("private-v2-generate", "", "write consumer synthetic transcript bundle exclusively")

type vectors struct {
	Version int      `json:"version"`
	Cases   []vector `json:"cases"`
}
type vector struct {
	Commitments map[string]any    `json:"commitments"`
	Digests     map[string]string `json:"digests"`
	Leaf        string            `json:"leaf_sha256"`
	Owner       string            `json:"owner_request_sha256"`
	Wire        map[string]any    `json:"wire"`
}

func TestPrivateCredentialVectors(t *testing.T) {
	if *input == "" {
		t.Skip("optional external vectors")
	}
	data, e := os.ReadFile(*input)
	must(t, e)
	var fixture vectors
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	must(t, d.Decode(&fixture))
	assert(t, fixture.Version == 1 && len(fixture.Cases) > 0)
	for i, v := range fixture.Cases {
		field := func(k string) string { return v.Commitments[k].(string) }
		num := func(k string) int64 { n, e := v.Commitments[k].(json.Number).Int64(); must(t, e); return n }
		b := Binding{field("deployment_id"), field("org_id"), field("issuer"), field("stream_id"), num("epoch")}
		g := Grant{ID: field("credential_id"), Subject: field("subject"), Family: field("credential_type"),
			Origin: field("origin"), Method: field("method"), Path: field("path"), Target: field("target_id"), Account: field("account_id"),
			Revision: num("revision"), Link: field("setup_link_id"), Expires: num("expires_ms"), LeaseCap: num("lease_cap_ms"),
			VerifierBinding: field("verifier_binding_hex")}
		op := Operation{ID: field("operation_id"), Action: field("action"), Nonce: field("nonce_hex")}
		proof, scope := g.commitmentFields(b, field("device_sha256"), field("peer_sha256"), field("rights_sha256"))
		intent := intentDigest(scope, proof, op, field("request_sha256"))
		assert(t, scope == v.Digests["scope_sha256"] && proof == v.Digests["proof_sha256"] && intent == v.Digests["intent_sha256"])
		w := v.Wire
		assert(t, w["proof_sha256"] == proof && w["scope_sha256"] == scope && w["intent_sha256"] == intent)
		pub := bytes64(w["management_key"].(string), 32)
		sig := bytes64(w["management_signature"].(string), 64)
		delete(w, "management_key")
		delete(w, "management_signature")
		w["management_key_sha256"] = digest(pub)
		for k, n := range w {
			if v, ok := n.(json.Number); ok {
				q, e := v.Int64()
				must(t, e)
				w[k] = q
			}
		}
		assert(t, ed25519.Verify(pub, transcript(w, v.Leaf), sig))
		assert(t, v.Owner == receiptDigest(w, v.Leaf))
		t.Logf("case %d %s verified", i+1, op.Action)
	}
}

func TestGeneratePrivateCredentialVectors(t *testing.T) {
	if *output == "" {
		t.Skip("optional export")
	}
	bundle := vectors{Version: 1}
	m := fixtures()
	b := m.binding
	for _, family := range []string{"machine", "setup", "pat"} {
		s := m.makeDuty(family)
		g := s.cfg.Grant
		for _, action := range families[family].Actions {
			now := time.Now().UnixMilli()
			op := newOperation(g, action)
			op.Nonce = key()
			op.Expires = now + 20000
			if family != "pat" {
				k, e := op.ephemeral(s.challengeKey)
				must(t, e)
				op.GatewayPeer = raw.EncodeToString(k.PublicKey().Bytes())
			}
			req, e := s.signer.prepare(b, g, op, Head{41, key(), now + 10000}, now)
			must(t, e)
			v := vector{Leaf: s.signer.Leaf, Owner: req.Expected}
			d := json.NewDecoder(bytes.NewReader(req.Wire))
			d.UseNumber()
			must(t, d.Decode(&v.Wire))
			reqHash := transport.Hash(domain, "request", g.Method, g.Path, g.Target, dec(g.Revision), op.Action, "0", digest(nil))
			v.Commitments = map[string]any{"credential_type": g.Family, "credential_id": g.ID, "verifier_binding_hex": g.VerifierBinding,
				"origin": g.Origin, "method": g.Method, "path": g.Path, "target_id": g.Target, "device_sha256": keyHash(g.device()), "peer_sha256": g.peer(),
				"setup_link_id": g.Link, "expires_ms": g.Expires, "lease_cap_ms": g.LeaseCap, "rights_sha256": rightsDigest(g), "deployment_id": b.Deployment,
				"org_id": b.Org, "issuer": b.Issuer, "stream_id": b.Stream, "epoch": b.Epoch, "revision": g.Revision, "subject": g.Subject, "account_id": g.Account,
				"action": action, "operation_id": op.ID, "nonce_hex": op.Nonce, "request_sha256": reqHash}
			proof, scope := g.commitments(b)
			v.Digests = map[string]string{"proof_sha256": proof, "scope_sha256": scope, "intent_sha256": g.intent(b, op),
				"local_policy_sha256": transport.Hash(domain, "policy", g.Origin, g.Method, g.Path, g.Target, keyHash(g.device()), g.peer(), g.Link, dec(g.Expires), dec(g.LeaseCap), rightsDigest(g))}
			bundle.Cases = append(bundle.Cases, v)
		}
	}
	f, e := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	must(t, e)
	must(t, json.NewEncoder(f).Encode(bundle))
	must(t, f.Close())
}
