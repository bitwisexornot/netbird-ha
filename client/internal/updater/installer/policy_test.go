// policy_test.go|client/internal/updater/installer/policy_test.go|rev 4.1.0
package installer

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSourceOnlyInstall(t *testing.T) {
	if SelfUpdateEnabled() {
		t.Fatal("self update enabled without a commissioned source")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "unrelated")
	if err := os.WriteFile(marker, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	i := NewWithDir(dir)
	if !errors.Is(i.RunInstallation(t.Context(), "4.1.0"), ErrSelfUpdateDisabled) ||
		!errors.Is(i.Setup(t.Context(), false, marker, dir), ErrSelfUpdateDisabled) {
		t.Fatal("uncommissioned installation accepted")
	}
	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "untouched" {
		t.Fatal("disabled installer modified staging directory")
	}
}
