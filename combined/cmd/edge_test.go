// edge_test.go | combined/cmd/edge_test.go | rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package cmd

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStage06ExternalRelayOwnsHealthListener(t *testing.T) {
	servers := &serverInstances{}
	require.NoError(t, servers.createHealthcheckServer(DefaultConfig()))
	require.Nil(t, servers.healthcheck)
}

func TestStage06CombinedTrustedProxyConfig(t *testing.T) {
	const base = `server:
  listenAddress: "192.0.2.50:8443"
  exposedAddress: "https://netbird.example.test"
  authSecret: "fixture-relay-secret"
  reverseProxy:
`
	t.Run("finite IPv4 and IPv6", func(t *testing.T) {
		clearCombinedConfigEnvironment(t)
		path := writeCombinedConfig(t, "valid.yaml", base+`    trustedPeers: ["192.0.2.7/32", "2001:db8::7/128"]
    trustedHTTPProxies: ["192.0.2.7/32"]
`)
		cfg, err := LoadConfig(path)
		require.NoError(t, err)
		require.NoError(t, cfg.Validate())
		mgmt, err := cfg.ToManagementConfig()
		require.NoError(t, err)
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("2001:db8::7/128")}, mgmt.ReverseProxy.TrustedPeers)
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")}, mgmt.ReverseProxy.TrustedHTTPProxies)
	})

	for _, tc := range []struct{ name, config, want string }{
		{"malformed peer", `trustedPeers: ["192.0.2.7/32", "marker-invalid-cidr"]`, "trustedPeers[1]"},
		{"malformed HTTP proxy", `trustedHTTPProxies: ["marker-invalid-cidr"]`, "trustedHTTPProxies[0]"},
		{"IPv4 default route", `trustedPeers: ["0.0.0.0/0"]`, "non-default IPv4 or IPv6 CIDR"},
		{"IPv6 default route", `trustedHTTPProxies: ["::/0"]`, "non-default IPv4 or IPv6 CIDR"},
		{"IPv4-mapped prefix", `trustedPeers: ["::ffff:192.0.2.0/120"]`, "non-default IPv4 or IPv6 CIDR"},
		{"short IPv4-mapped prefix", `trustedPeers: ["::ffff:192.0.2.0/80"]`, "non-default IPv4 or IPv6 CIDR"},
		{"unbound positional trust", `trustedHTTPProxiesCount: 1`, "requires explicit trustedPeers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearCombinedConfigEnvironment(t)
			path := writeCombinedConfig(t, "invalid.yaml", base+"    "+tc.config+"\n")
			cfg, err := LoadConfig(path)
			require.NoError(t, err)
			err = cfg.Validate()
			require.ErrorContains(t, err, tc.want)
			assert.NotContains(t, err.Error(), "marker-invalid-cidr")
			_, err = cfg.ToManagementConfig()
			require.ErrorContains(t, err, tc.want)
		})
	}
}
