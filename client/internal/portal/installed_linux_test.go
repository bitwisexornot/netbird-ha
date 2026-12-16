// installed_linux_test.go|client/internal/portal/installed_linux_test.go|rev 4.0.0
//go:build linux && !android && integration

package portal

import (
	"context"
	"flag"
	"testing"
	"time"
)

var expectedSession = flag.String("portal-session", "", "verify the current QEMU login session as local or background")
var expectedManagement = flag.String("portal-management", "", "verify a protected enrollment against this HTTPS origin")

// This probe exercises logind and enrollment files only. It sends no credentials.
func TestInstalledSession(t *testing.T) {
	if *expectedSession == "" {
		t.Skip("requires a commissioned test workstation")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	site, err := Load(ctx, *expectedManagement)
	if err != nil || !site.current(ctx) {
		t.Fatal("invalid local enrollment")
	}
	if site.verifier.Refresh(ctx) != nil {
		t.Fatal("cannot authenticate current issuer publication")
	}
	changed := *site
	changed.trust[0] ^= 1
	if changed.current(ctx) {
		t.Fatal("accepted replaced trust bundle")
	}
	changed = *site
	changed.config.Subject = ""
	if changed.current(ctx) {
		t.Fatal("accepted changed subject")
	}
	probe, closeSession, err := foregroundProbe(ctx)
	switch *expectedSession {
	case "local", "background":
	default:
		t.Fatal("unknown expected session type")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer closeSession()
	if probe() != (*expectedSession == "local") {
		t.Fatal("unexpected local enrollment eligibility")
	}
}
