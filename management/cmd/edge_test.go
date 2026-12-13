// edge_test.go | management/cmd/edge_test.go | rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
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

func TestStage06ManagementRedactsDiscoveryDiagnostics(t *testing.T) {
	const marker = "stage06-discovery-secret-marker"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, marker, http.StatusForbidden)
	}))
	t.Cleanup(server.Close)

	logger := log.StandardLogger()
	var output bytes.Buffer
	original := logger.Out
	logger.SetOutput(&output)
	t.Cleanup(func() { logger.SetOutput(original) })

	cfg := &nbconfig.Config{
		Relay:      &nbconfig.Relay{Addresses: []string{"rels://relay.example.test?" + marker}, Secret: marker},
		Signal:     &nbconfig.Host{URI: "signal.example.test?" + marker},
		HttpConfig: &nbconfig.HttpServerConfig{OIDCConfigEndpoint: server.URL + "?secret=" + marker},
	}
	LogConfigInfo(cfg)
	err := ApplyOIDCConfig(t.Context(), cfg)
	require.ErrorContains(t, err, "OIDC discovery endpoint returned HTTP 403")
	assert.NotContains(t, err.Error(), marker)
	assert.NotContains(t, output.String(), marker)
	assert.Contains(t, output.String(), "loading OIDC discovery configuration")
	assert.Contains(t, output.String(), "Signal endpoint configured")
}
