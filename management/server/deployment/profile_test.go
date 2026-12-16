// profile_test.go|management/server/deployment/profile_test.go|rev 3.0.0

//go:build linux

package deployment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("disposable guest root only")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "witness")
	p := Profile{PlacementFile: "/etc/netbranch/placement/allocation.toml", PlacementWitness: path, PlacementSHA256: SHA([]byte("allocation"))}
	if p.Placed() {
		t.Fatal("missing observation")
	}
	now := time.Now().UnixMilli()
	w := witness{p.PlacementSHA256, now, now + 4900, true}
	write := func(row witness) {
		b, err := json.Marshal(row)
		if err != nil || os.WriteFile(path, b, 0640) != nil {
			t.Fatal("witness fixture")
		}
	}
	write(w)
	if !p.Placed() {
		t.Fatal("current observation")
	}
	for _, bad := range []witness{{w.Digest, now - 6000, now - 1000, true}, {w.Digest, now + 30000, now + 30100, true}, {w.Digest, now, now + 5001, true}, {w.Digest, now, now + 4900, false}, {"other", now, now + 4900, true}} {
		write(bad)
		if p.Placed() {
			t.Fatal("invalid observation")
		}
	}
	write(w)
	if os.Link(path, path+".link") != nil || p.Placed() {
		t.Fatal("shared inode accepted")
	}
}
