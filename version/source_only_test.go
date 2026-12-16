// source_only_test.go|version/source_only_test.go|rev 4.1.0
package version

import "testing"

func TestSourceOnly(t *testing.T) {
	if versionURL != "" {
		t.Fatal("unexpected publication origin")
	}
	u := NewUpdate("local-only")
	u.StartFetcher()
	if u.fetchTicker != nil || u.fetchVersion() || u.LatestVersion() != nil {
		t.Fatal("self update polling is not available")
	}
	if DownloadUrl() != "https://github.com/bitwisexornot/netbranch#readme" {
		t.Fatal("unexpected download destination")
	}
}
