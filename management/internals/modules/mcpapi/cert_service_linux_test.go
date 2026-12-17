// cert_service_linux_test.go|management/internals/modules/mcpapi/cert_service_linux_test.go|rev 4.1.0
package mcpapi

import (
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
)

var signalDuty = flag.String("mcp-signal-duty", "", "disposable guest Signal pair, current, degraded or unavailable")
var certificateDuty = flag.String("mcp-certificate-duty", "", "disposable guest certificate duty, current or unavailable")

// TestCertificateDuty exercises the production Unix socket, public key and
// witness checks as a non-root Management reader. No administrator credentials
// or fallback inventory are available to the process.
func TestCertificateDuty(t *testing.T) {
	if *certificateDuty == "" && *signalDuty == "" {
		t.Skip("requires an enrolled guest publisher")
	}
	require.NotZero(t, os.Geteuid())
	const base = "/run/netbranch-observer-test/"
	_, err := os.ReadFile(base + "publisher/seed")
	require.ErrorIs(t, err, os.ErrPermission)
	w, err := LoadWitnesses(base+"inventory.json", strings.Repeat("a", 64))
	require.NoError(t, err)
	name, want := "list_expiring_certificates", *certificateDuty
	if *signalDuty != "" {
		require.Empty(t, *certificateDuty)
		name, want = "get_cluster_health", *signalDuty
	}
	op, ok := lookup(name)
	require.True(t, ok)
	p := &mcptrust.Proof{AccountID: "guest-account", UserID: "guest-user"}
	start := time.Now()
	out := w.query(t.Context(), p, op)
	elapsed := time.Since(start)
	if want == "degraded" && *signalDuty != "" {
		want = "current"
	}
	require.Equal(t, want, out["status"])
	switch {
	case *signalDuty != "" && want == "current":
		expected := object{"arms": int64(2), "ready": true}
		if *signalDuty == "degraded" {
			expected = object{"arms": int64(1), "ready": false}
		}
		require.Equal(t, expected, out["values"])
		t.Logf("Signal pair %s, ready=%t arms=%d", *signalDuty, expected["ready"], expected["arms"])
		require.False(t, out["partial"].(bool))
		require.Less(t, elapsed, 750*time.Millisecond)
	case *certificateDuty == "current":
		pem, err := os.ReadFile(base + "public.pem")
		require.NoError(t, err)
		expected := projectSample(unavailable(), op, certificates(pem, time.Now().Unix()), time.Now().Unix(), false)
		require.Equal(t, "current", expected["status"])
		require.Equal(t, expected["values"], out["values"])
		require.False(t, out["partial"].(bool))
		require.Less(t, elapsed, 750*time.Millisecond)
	default:
		require.NotContains(t, out, "values")
	}
	p.AccountID = "other-account"
	require.Equal(t, "unavailable", w.query(t.Context(), p, op)["status"])
	t.Logf("signed %s observation %s, duration %v, foreign account refused", name, want, elapsed)
}
