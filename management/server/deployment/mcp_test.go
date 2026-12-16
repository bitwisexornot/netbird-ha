// mcp_test.go|management/server/deployment/mcp_test.go|rev 3.0.0
package deployment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestMCPScope(t *testing.T) {
	zero := strings.Repeat("0", 64)
	p := Profile{Generation: 1, MCPEpoch: 7, MCPSHA256: SHA([]byte("profile")), MinimumEpoch: 7, CLIStream: uuid.NewString(), DashboardStream: uuid.NewString(), DeploymentID: uuid.NewString(), OrganizationID: uuid.NewString()}
	valid := MCPScope{p.MCPSHA256, uuid.NewString(), 7, zero, 200}
	if !p.AllowsMCP(&valid, nil, 199) || p.AllowsMCP(&valid, nil, 200) || p.AllowsMCP(nil, nil, 0) {
		t.Fatal("approval window")
	}
	for _, other := range []string{"", p.CLIStream, p.DashboardStream, p.DeploymentID, p.OrganizationID} {
		scope := valid
		scope.Stream = other
		if p.AllowsMCP(&scope, nil, 1) {
			t.Fatal("journal collision")
		}
	}
	if p.AllowsMCP(&valid, []RotationResource{{Stream: valid.Stream}}, 1) {
		t.Fatal("proxy stream reused")
	}
	in := TransitionInputs{Next: p, MCP: &valid}
	if !rotationMCP(in, nil, 199) {
		t.Fatal("genesis")
	}
	in.Old.MCPSHA256 = SHA([]byte("prior"))
	in.Old.MCPEpoch = 6
	if rotationMCP(in, nil, 199) {
		t.Fatal("lost predecessor")
	}
	valid.Previous = in.Old.MCPSHA256
	if !rotationMCP(in, nil, 199) {
		t.Fatal("approved renewal")
	}
	in.MCP = nil
	in.Next.MCPSHA256 = ""
	in.Next.MCPEpoch = 0
	if rotationMCP(in, nil, 199) {
		t.Fatal("silent removal")
	}
}

func TestMCPProfile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("disposable guest root only")
	}
	p := Profile{Version: 2, Tenant: "test", Issuer: "https://issuer.example", PublicSHA256: SHA([]byte("issuer")), MinimumKeyset: SHA([]byte("keys")), DeploymentID: uuid.NewString(), OrganizationID: uuid.NewString(), DashboardStream: uuid.NewString(), CLIStream: uuid.NewString(), MinimumEpoch: 1}
	file := filepath.Join(t.TempDir(), "deployment")
	load := func(hash string) (Profile, error) {
		p.MCPSHA256 = hash
		raw, err := json.Marshal(p)
		if err != nil || os.WriteFile(file, raw, 0600) != nil {
			t.Fatal("fixture")
		}
		return Load(file)
	}
	p.Issuer += "/tenant"
	if _, err := load(""); err == nil {
		t.Fatal("path-bearing issuer")
	}
	p.Issuer = "https://issuer.example"
	empty, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	digest := SHA([]byte("profile"))
	if _, err := load(digest); err == nil {
		t.Fatal("digest without epoch")
	}
	p.MCPEpoch = 1
	if _, err := load(""); err == nil {
		t.Fatal("epoch without digest")
	}
	p.MinimumEpoch = 2
	if _, err := load(digest); err == nil {
		t.Fatal("epoch below minimum")
	}
	p.MCPEpoch = 2
	active, err := load(digest)
	if err != nil || active.Digest == empty.Digest {
		t.Fatal("undetected scope change")
	}
	p.MCPEpoch = 3
	newer, err := load(digest)
	if err != nil || newer.Digest == active.Digest {
		t.Fatal("epoch missing from authority fingerprint")
	}
	for _, bad := range []string{" ", strings.Repeat("0", 64), strings.Repeat("B", 64), strings.Repeat("x", 64)} {
		if _, err := load(bad); err == nil {
			t.Fatal("noncanonical commitment")
		}
	}
}

func TestMCPMonotonicEnrollment(t *testing.T) {
	old := Profile{Generation: 1, MCPSHA256: SHA([]byte("profile")), MCPEpoch: 8, MinimumEpoch: 3}
	other := SHA([]byte("different profile"))
	for _, tc := range []struct {
		name, digest string
		epoch        int64
		valid        bool
	}{
		{"unchanged", old.MCPSHA256, 8, true},
		{"same digest higher epoch", old.MCPSHA256, 9, false},
		{"same digest older epoch", old.MCPSHA256, 7, false},
		{"different digest older epoch", other, 7, false},
		{"different digest same epoch", other, 8, false},
		{"renewal", other, 9, true},
		{"renewal forward gap", other, 11, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := old
			next.Generation++
			next.MCPSHA256 = tc.digest
			next.MCPEpoch = tc.epoch
			previous := old.MCPSHA256
			if next.MCPSHA256 == old.MCPSHA256 {
				previous = strings.Repeat("0", 64)
			}
			scope := MCPScope{tc.digest, uuid.NewString(), tc.epoch, previous, 500}
			in := TransitionInputs{Old: old, Next: next, MCP: &scope}
			if rotationMCP(in, nil, 499) != tc.valid {
				t.Fatal("invalid transition decision")
			}
			scope.Epoch++
			if rotationMCP(in, nil, 499) || next.AllowsMCP(&scope, nil, 499) {
				t.Fatal("enrollment mismatch")
			}
		})
	}
	if !rotationMCP(TransitionInputs{}, nil, 0) {
		t.Fatal("disabled deployment")
	}
}
