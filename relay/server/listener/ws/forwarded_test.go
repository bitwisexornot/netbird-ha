// forwarded_test.go | relay/server/listener/ws/forwarded_test.go | rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package ws

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/trustedproxy"
)

func TestStage06RelayForwardedRemoteAddress(t *testing.T) {
	trusted, err := trustedproxy.Parse("192.0.2.7/32,2001:db8::7/128")
	require.NoError(t, err)
	for _, tc := range []struct{ name, socket, ip, port, want string }{
		{"untrusted socket", "192.0.2.8:4040", "198.51.100.7", "9090", "192.0.2.8:4040"},
		{"trusted IPv4 socket", "192.0.2.7:4040", "198.51.100.7", "9090", "198.51.100.7:9090"},
		{"trusted IPv6 socket", "[2001:db8::7]:4040", "2001:db8::2", "9090", "[2001:db8::2]:9090"},
		{"incomplete pair", "192.0.2.7:4040", "198.51.100.7", "", "192.0.2.7:4040"},
		{"hostname", "192.0.2.7:4040", "example.test", "9090", "192.0.2.7:4040"},
		{"port overflow", "192.0.2.7:4040", "198.51.100.7", "65536", "192.0.2.7:4040"},
		{"zero port", "192.0.2.7:4040", "198.51.100.7", "0", "192.0.2.7:4040"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/relay", nil)
			r.RemoteAddr = tc.socket
			r.Header.Set("X-Real-Ip", tc.ip)
			r.Header.Set("X-Real-Port", tc.port)
			addr, err := RemoteAddr(r, trusted)
			require.NoError(t, err)
			require.Equal(t, tc.want, addr.String())
		})
	}

	r := httptest.NewRequest(http.MethodGet, "/relay", nil)
	r.RemoteAddr = "192.0.2.7:4040"
	r.Header.Add("X-Real-Ip", "198.51.100.7")
	r.Header.Add("X-Real-Ip", "198.51.100.8")
	r.Header.Set("X-Real-Port", "9090")
	addr, err := RemoteAddr(r, trusted)
	require.NoError(t, err)
	require.Equal(t, r.RemoteAddr, addr.String())
}
