// offline_test.go|management/server/geolocation/offline_test.go|rev 4.0.0
package geolocation

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalDatabaseRequirements(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewGeolocation(t.Context(), dir, false); !errors.Is(err, ErrLocalUnavailable) {
		t.Fatalf("unexpected offline result %v", err)
	}
	for i, name := range []string{"GeoLite2-City_20240305.mmdb", "geonames_20240305.db"} {
		src, err := os.ReadFile(filepath.Join("..", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), src, 0600); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if _, err := NewGeolocation(t.Context(), dir, false); err == nil || errors.Is(err, ErrLocalUnavailable) {
				t.Fatal("partial installation must fail")
			}
		}
	}
	original, mismatch := filepath.Join(dir, "geonames_20240305.db"), filepath.Join(dir, "geonames_20240306.db")
	if err := os.Rename(original, mismatch); err != nil {
		t.Fatal(err)
	}
	if _, err := NewGeolocation(t.Context(), dir, false); err == nil || errors.Is(err, ErrLocalUnavailable) {
		t.Fatal("mismatched local installation must fail")
	}
	if err := os.Rename(mismatch, original); err != nil {
		t.Fatal(err)
	}
	local, err := NewGeolocation(t.Context(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := local.Stop(); err != nil {
			t.Error(err)
		}
	}()
	countries, err := local.GetAllCountries()
	if err != nil || len(countries) == 0 {
		t.Fatal("empty country database")
	}
}
