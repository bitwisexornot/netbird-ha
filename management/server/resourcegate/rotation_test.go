// rotation_test.go|management/server/resourcegate/rotation_test.go|rev 2.1.0
//go:build linux

package resourcegate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
)

func TestRotationResources(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires protected guest fixtures")
	}
	_, p, _, _, _ := fixture(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "policy.json")
	cfg := signingProfile{Version: 2, Entries: []Enrollment{{Policy: p, SeedFile: filepath.Join(dir, "private-not-present")}}}
	d := deployment.Profile{DeploymentID: p.Deployment, OrganizationID: p.Org, Issuer: p.Issuer, ResourceFile: file}
	write := func() {
		raw, e := json.Marshal(cfg)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(file, raw, 0600); e != nil {
			t.Fatal(e)
		}
		d.ResourceSHA256 = deployment.SHA(raw)
	}
	write()
	list, e := RotationResources(d, p.Until/1000-1)
	if e != nil || len(list) != 1 || list[0] != (deployment.RotationResource{Resource: p.Resource, Stream: p.Stream, Epoch: p.Epoch, Audience: p.Audience}) {
		t.Fatal("resource enrollment", e)
	}
	if _, e = RotationResources(d, p.Until/1000+1); e == nil {
		t.Fatal("successor policy expired")
	}
	d.ResourceSHA256 = deployment.SHA([]byte("other"))
	if _, e = RotationResources(d, 0); e == nil {
		t.Fatal("unchecked file")
	}
	cfg.Entries[0].Policy.Until = 1
	write()
	if _, e = RotationResources(d, 0); e != nil {
		t.Fatal("historical enrollment", e)
	}
	cfg.Entries[0].Policy.Issuer = "other"
	write()
	if _, e = RotationResources(d, 0); e == nil {
		t.Fatal("wrong issuer")
	}
	cfg.Entries[0].Policy = p
	cfg.Entries[0].Arm = "A"
	cfg.ArmFile = "/protected/arm"
	write()
	if _, e = RotationResources(d, 0); e == nil {
		t.Fatal("missing arm")
	}
}
