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
	p := Profile{Generation: 1, MCPSHA256: SHA([]byte("profile")), MinimumEpoch: 7, CLIStream: uuid.NewString(), DashboardStream: uuid.NewString(), DeploymentID: uuid.NewString(), OrganizationID: uuid.NewString()}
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
	if rotationMCP(in, nil, 199) {
		t.Fatal("lost predecessor")
	}
	valid.Previous = in.Old.MCPSHA256
	if !rotationMCP(in, nil, 199) {
		t.Fatal("approved renewal")
	}
	in.MCP = nil
	in.Next.MCPSHA256 = ""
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
	empty, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	active, err := load(SHA([]byte("profile")))
	if err != nil || active.Digest == empty.Digest {
		t.Fatal("undetected scope change")
	}
	for _, bad := range []string{" ", strings.Repeat("0", 64), strings.Repeat("B", 64), strings.Repeat("x", 64)} {
		if _, err := load(bad); err == nil {
			t.Fatal("noncanonical commitment")
		}
	}
}
