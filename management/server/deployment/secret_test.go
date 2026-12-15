// secret_test.go|management/server/deployment/secret_test.go|rev 2.0.0

//go:build linux

package deployment

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func TestServicePrivateFile(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Geteuid() != 65534 {
			t.Skip("requires disposable root guest")
		}
		dir, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(dir, "key")
		if b, err := ReadSecret(key); err != nil || string(b) != "fixture" {
			t.Fatal("service-owned key unavailable")
		}
		if _, err := Read(key); err == nil {
			t.Fatal("service owner could supply policy")
		}
		if _, err := Read(filepath.Join(dir, "policy")); err != nil {
			t.Fatal("root policy unavailable")
		}
		for _, name := range []string{"linked", "alias", "public", "foreign", "policy"} {
			if _, err := ReadSecret(filepath.Join(dir, name)); err == nil {
				t.Fatal("unsafe service input", name)
			}
		}
		return
	}
	dir, e := os.MkdirTemp("/tmp", "service-identity-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	if e = os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	makeFile := func(name string, owner int, mode os.FileMode) {
		path := filepath.Join(dir, name)
		if os.WriteFile(path, []byte("fixture"), 0600) != nil || os.Chown(path, owner, 65534) != nil || os.Chmod(path, mode) != nil {
			t.Fatal("fixture")
		}
	}
	makeFile("key", 65534, 0600)
	makeFile("policy", 0, 0640)
	makeFile("public", 65534, 0640)
	makeFile("foreign", 65533, 0600)
	makeFile("linked", 65534, 0600)
	if os.Link(filepath.Join(dir, "linked"), filepath.Join(dir, "another")) != nil || os.Symlink("key", filepath.Join(dir, "alias")) != nil {
		t.Fatal("link fixture")
	}
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(self)
	binary := filepath.Join(dir, "probe")
	if e != nil || os.WriteFile(binary, b, 0755) != nil || os.Chmod(binary, 0755) != nil {
		t.Fatal("fixture executable")
	}
	proc := exec.Command(binary, "-test.run", "^TestServicePrivateFile$", "-test.v")
	proc.Dir = dir
	proc.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if out, e := proc.CombinedOutput(); e != nil {
		t.Fatalf("service UID verification %v %s", e, out)
	}
}
