// edge_test.go | management/cmd/edge_test.go | rev 0.85.1

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStage06ManagementRejectsUnsafeForwardingConfig(t *testing.T) {
	const invalidMarker = "test-redaction-marker-invalid-cidr"
	for _, tc := range []struct{ value, want string }{
		{`{"ReverseProxy":{"TrustedPeers":["` + invalidMarker + `"]}}`, "check reverse proxy CIDRs"},
		{`{"ReverseProxy":{"TrustedPeers":["0.0.0.0/0"]}}`, "trustedPeers"},
		{`{"ReverseProxy":{"TrustedHTTPProxies":["::/0"]}}`, "trustedHTTPProxies"},
	} {
		path := filepath.Join(t.TempDir(), "management.json")
		require.NoError(t, os.WriteFile(path, []byte(tc.value), 0o600))
		_, err := LoadMgmtConfig(t.Context(), path)
		require.ErrorContains(t, err, tc.want)
		assert.NotContains(t, err.Error(), invalidMarker)
	}
}
