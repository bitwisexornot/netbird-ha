// client_test.go|tests/integration/guest/ha_lease/client_test.go|rev 0.1.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build stage04_ha

package halease

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/netbirdio/netbird/shared/distributed"
)

func (r *nativeRedis) config(t *testing.T, name, namespace, instance string, overrides map[string]any) string {
	t.Helper()
	values := map[string]any{
		"redisAddress": r.address, "redisPasswordFile": r.passwordFile,
		"tls": true, "tlsCAFile": r.ca.file, "tlsServerName": redisHostname,
		"tlsCertFile": r.client.file, "tlsKeyFile": r.client.keyFile,
		"namespace": namespace, "instanceID": instance,
		"signingKeyFile": r.signingFile, "leaseTTL": "4s", "timeout": "600ms",
	}
	for field, value := range overrides {
		values[field] = value
	}
	data, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(r.directory, name+".yml")
	writePrivate(t, path, data)
	return path
}

func (r *nativeRedis) clientFor(t *testing.T, ctx context.Context, namespace, instance string) *distributed.Client {
	t.Helper()
	cfg, err := distributed.LoadConfig(r.config(t, instance, namespace, instance, nil))
	if err != nil {
		t.Fatal(err)
	}
	client, err := distributed.NewClient(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}
