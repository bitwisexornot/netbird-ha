// signal_tls_test.go|tests/integration/guest/ha_lease/signal_tls_test.go|rev 0.1.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build stage04_ha

package halease

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func waitForAdminOnly(t *testing.T, ctx context.Context, redis *nativeRedis) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		list, err := redis.admin.ClientList(ctx).Result()
		if err == nil && len(strings.Split(strings.TrimSpace(list), "\n")) == 1 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("Signal did not release its Redis connections")
}

func TestStandaloneRedisMutualTLS(t *testing.T) {
	backend := newNativeRedis(t)
	binary := stagedBinary(t, "netbird-signal")
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	issuer, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signalPort, metricsPort := port(t), port(t)
	if signalPort == metricsPort || signalPort == 10000 || metricsPort == 10000 {
		t.Fatal("temporary Signal ports conflicted")
	}
	command := func(ctx context.Context, config string) *exec.Cmd {
		return exec.CommandContext(ctx, binary, "run", "--log-file", "console", "--log-level", "error",
			"--port", strconv.Itoa(signalPort), "--metrics-port", strconv.Itoa(metricsPort),
			"--peer-auth-required", "--peer-auth-public-keys", base64.StdEncoding.EncodeToString(issuer),
			"--signal-ha-config", config)
	}
	for name, values := range map[string]map[string]any{
		"wrong-ca":   {"tlsCAFile": backend.wrongCA.file},
		"wrong-name": {"tlsServerName": "different.stage04.test"},
		"no-client":  {"tlsCertFile": "", "tlsKeyFile": ""},
	} {
		t.Run(name, func(t *testing.T) {
			path := backend.config(t, name, "stage04-tls", name, values)
			check, end := context.WithTimeout(ctx, 5*time.Second)
			defer end()
			output, err := command(check, path).CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || check.Err() != nil || !strings.Contains(strings.ToLower(string(output)), "redis") {
				t.Fatal("Signal did not promptly refuse incorrect Redis TLS inputs")
			}
			waitForAdminOnly(t, ctx, backend)
		})
	}
	good := backend.config(t, "correct", "stage04-tls", "correct", nil)
	occupied, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(signalPort)))
	if err != nil {
		t.Fatal(err)
	}
	check, end := context.WithTimeout(ctx, 8*time.Second)
	output, err := command(check, good).CombinedOutput()
	timedOut := check.Err() != nil
	end()
	_ = occupied.Close()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || timedOut || !strings.Contains(string(output), "address already in use") {
		t.Fatal("Signal did not promptly report the occupied primary listener")
	}
	waitForAdminOnly(t, ctx, backend)
	start := command(ctx, good)
	if err := start.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- start.Wait() }()
	t.Cleanup(func() { _ = start.Process.Kill() })
	endpoint := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(signalPort)) + "/health/signal-ha"
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(15 * time.Second)
	healthy := false
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("Signal exited before Redis mTLS readiness: %v", err)
		default:
		}
		response, err := client.Get(endpoint)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusNoContent {
				healthy = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !healthy {
		t.Fatal("Signal did not report routing ready over authenticated Redis mTLS")
	}
	if err := start.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Signal did not exit cleanly after SIGTERM: %v", err)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("Signal shutdown exceeded its deadline")
	}
	waitForAdminOnly(t, ctx, backend)
	t.Log("Redis mTLS readiness, incorrect CA/name/client rejection, and startup/shutdown cleanup")
}
