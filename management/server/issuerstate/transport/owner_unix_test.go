// owner_unix_test.go|management/server/issuerstate/transport/owner_unix_test.go|rev 2.1.0
//go:build unix

package transport

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCustody(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated guest root")
	}
	dir, err := os.MkdirTemp("/root", "issuer-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path, true); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path, true); err == nil {
		t.Fatal("secret with group access")
	}
	if _, err := ReadFile(path, false); err != nil {
		t.Fatal("public pin")
	}
	if err := os.Link(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path, false); err == nil {
		t.Fatal("hard link")
	}
	if err := os.Symlink(path, path+".sym"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path+".sym", false); err == nil {
		t.Fatal("symlink")
	}
}
