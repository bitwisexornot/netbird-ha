// config_test.go|shared/distributed/config_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.
//
//go:build unix

package distributed

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadSignalHAConfig(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "signing.key")
	input := filepath.Join(dir, "signal.yaml")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("3a", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	valid := fmt.Sprintf("namespace: customer:one\nredisAddress: 127.0.0.1:6379\nsigningKeyFile: %q\n", keyFile)
	writeConfig := func(t *testing.T, content string) {
		t.Helper()
		if err := os.WriteFile(input, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig(t, valid)
	cfg, err := LoadConfig(input)
	if err != nil || cfg.Namespace != "customer:one" || cfg.LeaseTTL != 15*time.Second || cfg.Timeout != 2*time.Second {
		t.Fatalf("unexpected effective settings: %+v, %v", cfg, err)
	}

	cases := map[string]string{
		"unknown setting":  "secretCanary: unredacted-value\n",
		"duplicate field":  "namespace: replaced\n",
		"second document":  "---\nnamespace: other\n",
		"invalid lease":    "leaseTTL: 1s\n",
		"invalid timeout":  "leaseTTL: 3s\ntimeout: 1500ms\n",
		"disabled TLS":     "tlsServerName: redis.invalid\n",
		"unpaired TLS key": "tls: true\ntlsKeyFile: /keys/redis.pem\n",
	}
	for name, settings := range cases {
		t.Run(name, func(t *testing.T) {
			writeConfig(t, valid+settings)
			if _, err := LoadConfig(input); err == nil || strings.Contains(err.Error(), "unredacted-value") {
				t.Fatalf("expected protected input rejection, got %v", err)
			}
		})
	}
	writeConfig(t, valid)
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(input); err == nil || !strings.Contains(err.Error(), "signingKeyFile") {
		t.Fatalf("readable signing key was accepted: %v", err)
	}
	if err := os.Chmod(keyFile, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "alias.yaml")
	if err := os.Symlink(input, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(link); err == nil {
		t.Fatal("configuration symlink was accepted")
	}
}

func TestRedisNamespaceEncoding(t *testing.T) {
	first := NamespaceKey("account:blue", "peer", "test")
	if first == NamespaceKey("account_blue", "peer", "test") ||
		first == NamespaceKey("account", "blue:peer", "test") ||
		first == NamespaceKey("account:blue", "peer:test") {
		t.Fatal("different namespace components produced the same Redis key")
	}
	token, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	owner := Owner{Node: "node:one", Token: token, Authenticated: true}
	if decoded, err := decodeOwner(owner.encode()); err != nil || decoded != owner {
		t.Fatalf("ownership record did not round trip: %v", err)
	}
}
