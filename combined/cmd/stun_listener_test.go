// stun_listener_test.go|combined/cmd/stun_listener_test.go|rev 4.0.0

package cmd

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEmbeddedSTUNUsesServiceIP(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Relay.Stun.Enabled = true
	first, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer first.Close()
	port := int(first.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	// The same UDP port is already in use on a different local address.
	// A wildcard listener would conflict with it.
	cfg.Server.ListenAddress = "127.0.0.2:443"
	cfg.Relay.Stun.Ports = []int{port}
	listeners, err := createSTUNListeners(cfg)
	require.NoError(t, err)
	defer cleanupSTUNListeners(listeners)
	require.Len(t, listeners, 1)
	addr := listeners[0].LocalAddr().(*net.UDPAddr)
	require.Equal(t, "127.0.0.2", addr.IP.String())
	require.Equal(t, port, addr.Port)
}

func TestEmbeddedSTUNRejectsImplicitOrAmbiguousExposure(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Relay.Stun.Enabled = true
	for _, tc := range []struct {
		listen string
		ports  []int
	}{
		{":443", []int{3478}},
		{"0.0.0.0:443", []int{3478}},
		{"[::]:443", []int{3478}},
		{"localhost:443", []int{3478}},
		{"127.0.0.1:443", []int{3478, 0}},
		{"127.0.0.1:443", []int{-1}},
		{"127.0.0.1:443", []int{65536}},
		{"127.0.0.1:443", []int{3478, 3478}},
	} {
		cfg.Server.ListenAddress = tc.listen
		cfg.Relay.Stun.Ports = tc.ports
		listeners, err := createSTUNListeners(cfg)
		require.Error(t, err)
		require.Nil(t, listeners)
	}
}
