// combined_tls_test.go|tests/integration/guest/ha_lease/combined_tls_test.go|rev 0.1.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build stage04_ha

package halease

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCombinedRedisCleanupOnPartialStartup(t *testing.T) {
	backend := newNativeRedis(t)
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	binary := stagedBinary(t, "netbird-server")
	occupied, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	_, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(issuer)
	if err != nil {
		t.Fatal(err)
	}
	issuerFile := filepath.Join(backend.directory, "issuer.pem")
	writePrivate(t, issuerFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	data := filepath.Join(backend.directory, "combined-data")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	encryption := make([]byte, 32)
	if _, err := rand.Read(encryption); err != nil {
		t.Fatal(err)
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port(t)))
	config, err := json.Marshal(map[string]any{"server": map[string]any{
		"listenAddress": address, "exposedAddress": "http://" + address,
		"metricsPort": port(t), "stunPorts": []int{occupied.LocalAddr().(*net.UDPAddr).Port},
		"logFile": "console", "logLevel": "warn", "dataDir": data,
		"disableAnonymousMetrics": true, "disableGeoliteUpdate": true,
		"store":              map[string]any{"engine": "sqlite", "encryptionKey": base64.StdEncoding.EncodeToString(encryption)},
		"auth":               map[string]any{"issuer": "http://" + address + "/oauth2"},
		"signalHAConfigFile": backend.config(t, "combined-redis", "stage04-tls", "combined", nil),
		"peerAuth":           map[string]any{"signingKeyFile": issuerFile, "required": true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(backend.directory, "combined.yml")
	writePrivate(t, path, config)

	output, err := exec.CommandContext(ctx, binary, "--config", path).CombinedOutput()
	var exit *exec.ExitError
	message := string(output)
	if !errors.As(err, &exit) || ctx.Err() != nil ||
		!strings.Contains(message, "failed to create STUN listener") ||
		!strings.Contains(message, "address already in use") {
		t.Fatal("Combined did not report the intended partial-startup UDP bind failure")
	}
	waitForAdminOnly(t, ctx, backend)
	t.Log("Combined started authenticated Redis routing before the occupied STUN bind and released its connections")
}
