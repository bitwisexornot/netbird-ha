// recovery_signed_test.go|management/server/issuerstate/recovery_signed_test.go|rev 4.1.0

package issuerstate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/google/uuid"
)

var signedSnapshot = flag.Bool("issuer-signed-snapshot", false, "exercise the full private snapshot transcript with disposable in-process signing keys")

type requestedPage struct {
	ID   string `json:"snapshot_id"`
	Page int64  `json:"page"`
}

// This local fixture replaces HTTP and the external signer only. The production
// reader generates the request, verifies the checkpoint, decodes the envelope
// and checks the event chain. No fixture key is installed or written to disk.
type signedPageFeed struct {
	series   *recoverySeries
	id, leaf string
	key      ed25519.PublicKey
	private  ed25519.PrivateKey
	verified int64
}

func (f *signedPageFeed) PostEvidence(ctx context.Context, path string, request []byte) ([]byte, transport.Evidence, error) {
	var req struct {
		Scope
		Params requestedPage `json:"params"`
	}
	if ctx.Err() != nil || path != "/private/snapshot" || !bytes.HasSuffix(request, []byte{'\n'}) ||
		transport.Decode(request, &req) != nil || req.Scope != f.series.scope ||
		req.Params.ID != f.id || req.Params.Page != f.verified || req.Params.Page >= int64(len(f.series.previous)) {
		return nil, transport.Evidence{}, ErrInvalid
	}
	page := f.series.page(f.id, req.Params.Page)
	raw, err := json.Marshal(page)
	if err != nil {
		return nil, transport.Evidence{}, err
	}
	now := nowMS()
	body, err := json.Marshal(reply{Scope: req.Scope, Checkpoint: Checkpoint{page.Cursor, page.Digest, now, now + 14000}, Snapshot: raw})
	if err != nil {
		return nil, transport.Evidence{}, err
	}
	// The issuer emits compact, sorted JSON plus one terminal LF. Preserve
	// integer precision across the conversion to sorted object keys.
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var object map[string]any
	if err := d.Decode(&object); err != nil {
		return nil, transport.Evidence{}, err
	}
	body, err = json.Marshal(object)
	if err != nil {
		return nil, transport.Evidence{}, err
	}
	body = append(body, '\n')
	message := "WAVE-EXCHANGE\n" + path + "\n" + f.leaf + "\n" + transport.SHA256(request) + "\n" + transport.SHA256(body) + "\n"
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.private, []byte(message)))
	if !transport.Verify(f.key, path, f.leaf, request, body, sig) {
		return nil, transport.Evidence{}, transport.ErrRefused
	}
	// Keep the modified reply valid JSON. An in-place event alteration, even
	// with an unchanged declared page digest, must fail before assembly.
	modified := bytes.Replace(body, []byte("subject_suspended"), []byte("disabled"), 1)
	if bytes.Equal(modified, body) || transport.Verify(f.key, path, f.leaf, request, modified, sig) ||
		transport.Verify(f.key, "/private/poll", f.leaf, request, body, sig) {
		return nil, transport.Evidence{}, ErrGap
	}
	if req.Params.Page == 0 || req.Params.Page == page.Pages-1 {
		if transport.Verify(f.key, path, Zero, request, body, sig) ||
			transport.Verify(f.key, path, f.leaf, request[:len(request)-1], body, sig) ||
			transport.Verify(f.key, path, f.leaf, request, body[:len(body)-1], sig) {
			return nil, transport.Evidence{}, ErrGap
		}
	}
	f.verified++
	return body, transport.Evidence{ClientSHA256: f.leaf, SigningSHA256: transport.SHA256(f.key), Signature: sig}, nil
}

func TestRecoverySignedStreamingLimit(t *testing.T) {
	if !*signedSnapshot {
		t.Skip("requires -issuer-signed-snapshot")
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	s := sample()
	const pages = 4096
	// A disposable digest stands for the authenticated client leaf. TLS
	// certificate handling and SQL recovery have separate test boundaries.
	f := &signedPageFeed{series: newRecoverySeries(s, nil, pages), id: uuid.NewString(), leaf: transport.SHA256([]byte(uuid.NewString())), key: pub, private: private}
	a := assembly{id: f.id}
	r := reader{scope: s, client: f, margin: 1000, start: time.Now()}
	for i := range int64(pages) {
		var page snapshot
		p, err := r.call(t.Context(), "snapshot", requestedPage{f.id, i}, &page)
		if err != nil {
			t.Fatalf("signed page %d: %v", i, err)
		}
		if err = a.add(s, p.cp, page); err != nil {
			t.Fatalf("manifest page %d: %v", i, err)
		}
		if (i+1)%512 == 0 {
			t.Logf("verified=%d cursor=%d elapsed=%s", f.verified, a.pos.Cursor, time.Since(r.start))
		}
	}
	if f.verified != pages || a.next != pages || a.pos != f.series.head || a.pos.Cursor != 131072 {
		t.Fatal("incomplete signed recovery")
	}
	t.Logf("signed_pages=%d terminal_records=%d altered_replies_refused=%d wrong_paths_refused=%d", f.verified, a.pos.Cursor, f.verified, f.verified)
}
