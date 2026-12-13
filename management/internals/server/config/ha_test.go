// ha_test.go|management/internals/server/config/ha_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build unix

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadManagementHA(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ha.yml")
	valid := "clusterID: management-one\npostgresDSNFile: /tmp/main\n" +
		"eventPostgresDSNFile: /tmp/events\nredisURLFile: /tmp/redis\n" +
		"accessLogPostgresDSNFile: /tmp/access\n" +
		"networkMapReplicaDSNFile: /tmp/replica\nmcpEnabled: true\nmcpTools: [list_peers]\n"
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadManagementHA(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClusterID != "management-one" || cfg.NetworkMapReplicaDSNFile != "/tmp/replica" ||
		cfg.AccessLogPostgresDSNFile != "/tmp/access" ||
		!cfg.MCPEnabled || len(cfg.MCPTools) != 1 || cfg.MCPTools[0] != "list_peers" {
		t.Fatal("protected settings were not loaded")
	}

	tests := []string{
		strings.Replace(valid, "management-one", "Invalid/Namespace", 1),
		strings.Replace(valid, "eventPostgresDSNFile: /tmp/events\n", "", 1),
		valid + "unexpected: possible-secret\n",
		valid + "---\nclusterID: second\n",
	}
	for _, raw := range tests {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadManagementHA(path); err == nil || strings.Contains(err.Error(), "possible-secret") {
			t.Fatal("malformed configuration must be rejected without echoing its contents")
		}
	}
}

func TestReadManagementHASecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "redis")
	const secret = "redis://user:abc@localhost/0"
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	value, err := ReadManagementHASecret("redisURLFile", path)
	if err != nil || value != secret {
		t.Fatal("expected one private setting")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadManagementHASecret("redisURLFile", link); err == nil {
		t.Fatal("credential symlink should be refused")
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadManagementHASecret("redisURLFile", path); err == nil {
		t.Fatal("group-readable credential should be refused")
	}
}
