// preflight_test.go|management/tools/mcp-observer/preflight_test.go|rev 4.2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestObserverDependencies(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("isolated root-owned guest configuration required")
	}
	d, err := os.MkdirTemp("/run", "nb-witness-")
	require.NoError(t, err)
	defer os.RemoveAll(d)
	role, seed, input, ca := filepath.Join(d, "role"), filepath.Join(d, "seed"), filepath.Join(d, "pair"), filepath.Join(d, "ca")
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(seed, key.Seed(), 0600))
	save := func(p string, v any) {
		t.Helper()
		b, e := json.Marshal(v)
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(p, b, 0600))
	}
	cfg := map[string]any{"scope": strings.Repeat("1", 64), "version": 1, "keyFile": seed, "tool": "list_expiring_certificates", "input": input}
	save(role, cfg)
	require.True(t, preflight(role))
	cfg["tool"] = "get_cluster_health"
	cfg["source"] = "signal-pair"
	save(role, cfg)
	require.False(t, preflight(role))
	save(input, map[string]any{"serverName": "site.example.test", "caFile": ca, "a": map[string]string{"address": "10.1.1.1:443", "leafSHA256": strings.Repeat("2", 64)}, "b": map[string]string{"address": "10.1.1.2:443", "leafSHA256": strings.Repeat("3", 64)}})
	require.False(t, preflight(role))
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	require.NoError(t, err)
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	require.NoError(t, os.WriteFile(ca, block, 0600))
	require.True(t, preflight(role))
	require.NoError(t, os.WriteFile(ca, append(block, block...), 0600))
	require.False(t, preflight(role))
	require.NoError(t, os.WriteFile(ca, block, 0600))
	require.NoError(t, os.Truncate(seed, 31))
	require.False(t, preflight(role))
}
