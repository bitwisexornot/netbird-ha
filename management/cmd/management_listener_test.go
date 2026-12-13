// management_listener_test.go|management/cmd/management_listener_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package cmd

import (
	"testing"

	"github.com/stretchr/testify/require"

	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/idp"
)

func TestApplyManagementListener(t *testing.T) {
	for _, tc := range []struct {
		name, configured, bound, local string
		flag, port                     int
		tls                            bool
	}{
		{name: "http defaults", bound: ":80", local: "127.0.0.1:80", port: 80},
		{name: "tls defaults", bound: ":443", port: 443, tls: true},
		{name: "explicit internal", configured: "127.0.0.2:18168", bound: "127.0.0.2:18168", local: "127.0.0.2:18168", port: 18168},
		{name: "explicit port override", configured: "[::]:18168", bound: "[::]:18169", local: "[::1]:18169", flag: 18169, port: 18169},
		{name: "explicit TLS", configured: "127.0.0.2:18168", bound: "127.0.0.2:18168", port: 18168, tls: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &nbconfig.Config{ListenAddress: tc.configured, EmbeddedIdP: &idp.EmbeddedIdPConfig{Enabled: true}}
			port, err := applyManagementListener(cfg, tc.flag, tc.flag != 0, tc.tls)
			require.NoError(t, err)
			require.Equal(t, tc.port, port)
			require.Equal(t, tc.bound, cfg.ListenAddress)
			require.Equal(t, tc.local, cfg.EmbeddedIdP.LocalAddress)
		})
	}

	for _, value := range []string{"0.0.0.0:0", "[::1]:65536", "local.test:443", "::1:80", "127.0.0.1:http", "[fe80::1%eth0]:80"} {
		_, err := applyManagementListener(&nbconfig.Config{ListenAddress: value}, 80, false, false)
		require.Error(t, err)
	}
}
