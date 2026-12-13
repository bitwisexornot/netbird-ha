// management_transport_key_test.go|management/internals/server/management_transport_key_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package server

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/encryption"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func TestManagementHATransportIdentity(t *testing.T) {
	const authority = "fixture-management-authority"
	secret := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x27}, 32))

	transport := func(secret, authority string) wgtypes.Key {
		t.Helper()
		key, err := managementHATransportKey(secret, authority)
		require.NoError(t, err)
		manager, err := nbgrpc.NewTimeBasedAuthSecretsManager(nil, nil, nil, nil, nil, nbgrpc.WithManagementTransportKey(key))
		require.NoError(t, err)
		private, err := manager.GetWGKey()
		require.NoError(t, err)
		return private
	}
	left := transport(secret, authority)
	right := transport(secret, authority)
	require.Equal(t, left.PublicKey(), right.PublicKey())
	require.NotEqual(t, left.PublicKey(), transport(secret, "other-fixture-authority").PublicKey())

	// A client can fetch one replica's public key and send its encrypted
	// request to another replica through the load balancer.
	peer, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	request := &proto.LoginRequest{Meta: &proto.PeerSystemMeta{Hostname: "ha-transport-fixture"}}
	encrypted, err := encryption.EncryptMessage(left.PublicKey(), peer, request)
	require.NoError(t, err)
	decoded := &proto.LoginRequest{}
	require.NoError(t, encryption.DecryptMessage(peer.PublicKey(), right, encrypted, decoded))
	require.Equal(t, request.GetMeta().GetHostname(), decoded.GetMeta().GetHostname())

	_, err = managementHATransportKey(secret, "")
	require.Error(t, err)
	_, err = managementHATransportKey("invalid", authority)
	require.Error(t, err)
	standalone := func() wgtypes.Key {
		t.Helper()
		manager, err := nbgrpc.NewTimeBasedAuthSecretsManager(nil, nil, nil, nil, nil)
		require.NoError(t, err)
		key, err := manager.GetWGKey()
		require.NoError(t, err)
		return key.PublicKey()
	}
	require.NotEqual(t, standalone(), standalone())
}
