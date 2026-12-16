// protocol_test.go|management/server/issuerstate/protocol_test.go|rev 2.0.0

package issuerstate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/google/uuid"
	"strings"
	"testing"
	"time"
)

func sample() Scope {
	return Scope{1, uuid.NewString(), uuid.NewString(), uuid.NewString(), "https://issuer.example", "netbranch-cli", 1}
}
func TestPairedScope(t *testing.T) {
	s := sample()
	s.Audience = "netbranch-proxy-a123456789"
	if !s.valid() {
		t.Fatal("valid reader rejected")
	}
	s.Audience = "netbranch-proxy-a1234567890"
	if s.valid() {
		t.Fatal("reader name too long")
	}
	s.Audience = "netbranch-dashboard"
	s.Issuer += "/tenant"
	if s.valid() {
		t.Fatal("path-bearing issuer")
	}
}

func TestCorrelation(t *testing.T) {
	for _, v := range []struct{ issuer, audience, jti, want string }{
		{"https://issuer.example", "netbranch-cli", "00000000-0000-4000-8000-00000000000a", "7ef15f9b47a9e6270586853c98621e8fe06b1a159742fd218a8e534fb8909c76"},
		{"https://issuer.example", "netbranch-dashboard", "00000000-0000-4000-8000-00000000000a", "869c15f4f48c7949a1d19c5cae2ad6da11f80fd1444b8b3a68a411427b2ef0ed"},
		{"https://issuer.example/", "netbranch-cli", "00000000-0000-4000-8000-00000000000a", "7f5ecaf15d7ed5d5cbd5b4acfc6c51a431f62770761b026e8aedd4456e3806e4"},
		{"https://auth.example", "netbranch-dashboard", "00000000-0000-4000-8000-000000000001", "bfa3dff699fc6d02f25e0928ac0af9f2b077556d6b0ed7c21cc80fc627f40b94"},
		{"https://auth.example", "netbranch-cli", "00000000-0000-4000-8000-000000000001", "11dc65d569576d203097d9bc7d26754d5b0a0f6d64827c46d855abcead502ad3"},
	} {
		if transport.Hash("netbranch", "token", v.issuer, v.audience, v.jti) != v.want {
			t.Fatal("correlation mismatch", v.audience)
		}
	}
	if validUUID("00000000-0000-4000-8000-00000000000A") {
		t.Fatal("noncanonical UUID")
	}
}

func TestCheckpoint(t *testing.T) {
	p := Checkpoint{1, strings.Repeat("b", 64), 10000, 25000}
	if !p.valid(15000, 100) || p.valid(9999, 100) || p.valid(24900, 100) || !p.follows(p) {
		t.Fatal("time bounds")
	}
	newer := p
	newer.Expires++
	if newer.valid(20000, 10) || newer.follows(p) {
		t.Fatal("lifetime expanded")
	}
	newer = p
	newer.Digest = Zero
	if newer.valid(15000, 100) || newer.follows(p) {
		t.Fatal("forged head")
	}
}

func TestCompleteEntitlement(t *testing.T) {
	s := sample()
	for _, n := range []int{0, 1, 63, 64, 65} {
		data := Entitlement{Subject: uuid.NewString(), Revision: 1, Count: int64(n), Version: 7, Complete: true}
		var text strings.Builder
		for i := 1; i <= n; i++ {
			m := Member{uuid.NewString(), fmt.Sprintf("00000000-0000-4000-8000-%012d", i), transport.SHA256([]byte(fmt.Sprint(i)))}
			data.Members = append(data.Members, m)
			text.WriteString(m.Connector + m.Resource + m.Label)
		}
		data.Digest = transport.Hash(domain, "entitlement", s.OrgID, data.Subject, "7", fmt.Sprint(n), "true", text.String())
		valid := func() bool { return data.valid(s, data.Subject, 1, data.Digest) }
		if valid() != (n <= 64) {
			t.Fatal("boundary", n)
		}
		if n == 65 {
			data.Members = data.Members[:64]
			data.Complete = false
			if valid() {
				t.Fatal("truncated positive result")
			}
		}
		if n == 64 {
			data.Members[1].Label = data.Members[0].Label
			if valid() {
				t.Fatal("duplicate label")
			}
		}
	}
}

func TestSnapshot(t *testing.T) {
	s := sample()
	for _, n := range []int{0, 1, 32, 33, 64, 70, 131072} {
		sID := uuid.NewString()
		pages := make([]snapshot, max(1, (n+31)/32))
		digest := Zero
		for i := 0; i < n; i++ {
			who := uuid.NewString()
			e := Event{Cursor: int64(i + 1), Previous: digest, ID: uuid.NewString(), OperationID: uuid.NewString(),
				Reason: "subject_suspended", Scope: "subject", Target: who, Subject: &who, Revision: 1, Effective: 1}
			digest = e.hash(s)
			e.Digest = digest
			pages[i/32].Items = append(pages[i/32].Items, e)
		}
		all := sha256.New()
		for i := range pages {
			pg := &pages[i]
			pg.ID = sID
			pg.Page = int64(i)
			pg.Pages = int64(len(pages))
			pg.cursor = cursor{int64(n), digest}
			ch := sha256.New()
			for _, e := range pg.Items {
				ch.Write([]byte(e.Digest))
			}
			pg.Chunk = hex.EncodeToString(ch.Sum(nil))
			all.Write([]byte(pg.Chunk))
		}
		cp := Checkpoint{int64(n), digest, 100, 200}
		a := assembly{id: sID}
		for i := range pages {
			pages[i].Final = hex.EncodeToString(all.Sum(nil))
			bad := pages[i]
			bad.Chunk = Zero
			if a.add(s, cp, bad) == nil {
				t.Fatal("bad chunk")
			}
			if a.add(s, cp, pages[i]) != nil {
				t.Fatal("rejected page", n, i)
			}
		}
		if a.next != int64(len(pages)) {
			t.Fatal("incomplete")
		}
		a = assembly{id: sID}
		pages[0].Final = Zero
		ok := true
		for _, p := range pages {
			if a.add(s, cp, p) != nil {
				ok = false
				break
			}
		}
		if ok {
			t.Fatal("forged final digest")
		}
	}
}

func TestMonotonicDeadline(t *testing.T) {
	now := time.Now()
	cp := Checkpoint{1, strings.Repeat("c", 64), now.UnixMilli() - 1, now.UnixMilli() + 12000}
	r := reader{start: now, margin: 1000}
	if r.pin(cp, now) != nil {
		t.Fatal("fresh checkpoint")
	}
	r.until = now.Add(2 * time.Second)
	if r.pin(cp, now.Add(time.Second)) != nil || !r.until.Equal(now.Add(2*time.Second)) {
		t.Fatal("extended replay")
	}
	if r.pin(cp, now.Add(2*time.Second)) == nil {
		t.Fatal("stale monotonic replay")
	}
}

func TestDashboardHostCapability(t *testing.T) {
	s := sample()
	subject := uuid.NewString()
	digest := strings.Repeat("a", 64)
	ev := Event{Cursor: 3, Previous: Zero, ID: uuid.NewString(), OperationID: uuid.NewString(), Reason: "host_granted", Scope: "generation", Target: digest, Subject: &subject, Revision: 2, Effective: 1, Horizon: 100, Group: &digest, Complete: true}
	cp := Checkpoint{3, digest, 7, 100}
	for _, aud := range []string{"netbranch-cli", "netbranch-proxy-lab", "netbranch-dashboard"} {
		s.Audience = aud
		ev.Digest = ev.hash(s)
		if ev.valid(s, cp) != (aud == "netbranch-dashboard") {
			t.Fatalf("unexpected host scope %s", aud)
		}
	}
	ev.Complete = false
	ev.Digest = ev.hash(s)
	if ev.valid(s, cp) {
		t.Fatal("accepted an incomplete host grant")
	}
}
