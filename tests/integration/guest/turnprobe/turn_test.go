// turn_test.go|tests/integration/guest/turnprobe/turn_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build stage06_turn && linux

package turnprobe

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/golang/protobuf/proto"
	"github.com/pion/stun/v3"
	pionturn "github.com/pion/turn/v4"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/netbirdio/netbird/encryption"
	mgmt "github.com/netbirdio/netbird/shared/management/proto"
)

var fixturePath = flag.String("fixture", "", "private Stage 06 TURN fixture")

const (
	turnIP         = "192.0.2.10"
	clientIP       = "192.0.2.20"
	echoIP         = "192.0.2.30"
	turnPort       = 13479
	firstRelayPort = 14100
	lastRelayPort  = 14119
)

type fixture struct {
	ManagementAddress string `json:"management_address"`
	SetupKeyFile      string `json:"setup_key_file"`
}

func privateFile(t *testing.T, path string) []byte {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular() && info.Mode().Perm() == 0o600 && info.Size() < 4096)
	require.Equal(t, uint32(0), info.Sys().(*syscall.Stat_t).Uid)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}

func requireGuest(t *testing.T) {
	t.Helper()
	info, err := os.Lstat("/run/netbird-ha-qemu-stage01")
	require.NoError(t, err)
	require.True(t, os.Geteuid() == 0 && info.Mode().IsRegular() && info.Mode().Perm()&0o022 == 0 && info.Sys().(*syscall.Stat_t).Uid == 0)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "systemd-detect-virt", "--vm").Output()
	require.NoError(t, err)
	require.Contains(t, []string{"qemu", "kvm"}, strings.TrimSpace(string(data)))
}

func endpoint() string { return net.JoinHostPort(turnIP, strconv.Itoa(turnPort)) }

func client(t *testing.T, user, password string) (*pionturn.Client, net.PacketConn) {
	t.Helper()
	transport, err := net.ListenPacket("udp4", net.JoinHostPort(clientIP, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = transport.Close() })
	turn, err := pionturn.NewClient(&pionturn.ClientConfig{
		STUNServerAddr: endpoint(), TURNServerAddr: endpoint(), Conn: transport,
		Username: user, Password: password, RTO: 40 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(turn.Close)
	require.NoError(t, turn.Listen())
	return turn, transport
}

func testSTUN(t *testing.T) {
	t.Helper()
	stunClient, transport := client(t, "", "")
	reflected, err := stunClient.SendBindingRequest()
	require.NoError(t, err)
	require.Equal(t, transport.LocalAddr().String(), reflected.String(), "STUN Binding should return the observed endpoint")
	fmt.Println("CASE_PASS turn_independent_stun_binding")
}

func assertUDPRoundTrip(t *testing.T, cred *mgmt.ProtectedHostConfig) {
	t.Helper()
	t.Run("authenticated_udp_relay", func(t *testing.T) {
		turn, transport := client(t, cred.GetUser(), cred.GetPassword())
		allocation, err := turn.Allocate()
		require.NoError(t, err, "coturn must accept the Management-issued credential")
		defer allocation.Close()
		address, ok := allocation.LocalAddr().(*net.UDPAddr)
		require.True(t, ok)
		require.Equal(t, turnIP, address.IP.String())
		require.GreaterOrEqual(t, address.Port, firstRelayPort)
		require.LessOrEqual(t, address.Port, lastRelayPort)
		require.NotEqual(t, transport.LocalAddr().String(), address.String())
		target, err := net.ListenPacket("udp4", net.JoinHostPort(echoIP, "0"))
		require.NoError(t, err)
		defer target.Close()
		deadline := time.Now().Add(4 * time.Second)
		require.NoError(t, allocation.SetReadDeadline(deadline))
		require.NoError(t, target.SetDeadline(deadline))
		message := []byte("stage06-authenticated-turn-echo")
		_, err = allocation.WriteTo(message, target.LocalAddr())
		require.NoError(t, err)
		packet := make([]byte, 128)
		n, source, err := target.ReadFrom(packet)
		require.NoError(t, err)
		require.Equal(t, address.String(), source.String(), "the datagram must originate from the allocated relay endpoint")
		require.Equal(t, message, packet[:n])
		_, err = target.WriteTo(packet[:n], source)
		require.NoError(t, err)
		n, source, err = allocation.ReadFrom(packet)
		require.NoError(t, err)
		require.Equal(t, target.LocalAddr().String(), source.String())
		require.Equal(t, message, packet[:n])
	})
}

func assertAuthorizationDenied(t *testing.T, label, user, password string) {
	t.Helper()
	t.Run(label, func(t *testing.T) {
		turn, _ := client(t, user, password)
		allocation, err := turn.Allocate()
		if allocation != nil {
			_ = allocation.Close()
		}
		require.ErrorContains(t, err, "error 401", "allocation must receive an explicit authorization denial")
	})
}

func authorizedSync(t *testing.T, cfg fixture) (mgmt.ManagementService_SyncClient, wgtypes.Key, wgtypes.Key) {
	t.Helper()
	host, port, err := net.SplitHostPort(cfg.ManagementAddress)
	require.NoError(t, err)
	address, err := netip.ParseAddr(host)
	require.NoError(t, err)
	portNumber, err := strconv.ParseUint(port, 10, 16)
	require.NoError(t, err)
	require.True(t, address.IsLoopback() && portNumber >= 1024, "Management fixture must remain on the guest loopback")
	conn, err := grpc.NewClient("passthrough:///"+cfg.ManagementAddress, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := mgmt.NewManagementServiceClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	t.Cleanup(cancel)
	server, err := client.GetServerKey(ctx, &mgmt.Empty{})
	require.NoError(t, err)
	serverKey, err := wgtypes.ParseKey(server.GetKey())
	require.NoError(t, err)
	peerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	wrap := func(message proto.Message) *mgmt.EncryptedMessage {
		body, encryptErr := encryption.EncryptMessage(serverKey, peerKey, message)
		require.NoError(t, encryptErr)
		return &mgmt.EncryptedMessage{WgPubKey: peerKey.PublicKey().String(), Body: body}
	}
	meta := &mgmt.PeerSystemMeta{Hostname: "stage06-turn-fixture", GoOS: "linux", OS: "linux", Core: "linux"}
	setupKey := strings.TrimSpace(string(privateFile(t, cfg.SetupKeyFile)))
	reply, err := client.Login(ctx, wrap(&mgmt.LoginRequest{SetupKey: setupKey, Meta: meta}))
	require.NoError(t, err, "encrypted fixture peer enrollment")
	var login mgmt.LoginResponse
	require.NoError(t, encryption.DecryptMessage(serverKey, peerKey, reply.GetBody(), &login))
	require.NotEmpty(t, login.GetPeerConfig().GetAddress())
	stream, err := client.Sync(ctx, wrap(&mgmt.SyncRequest{Meta: meta}))
	require.NoError(t, err)
	return stream, serverKey, peerKey
}

func nextCredential(t *testing.T, stream mgmt.ManagementService_SyncClient, server, peer wgtypes.Key, previous string) *mgmt.ProtectedHostConfig {
	t.Helper()
	for {
		message, err := stream.Recv()
		require.NoError(t, err, "Management must deliver TURN credentials on the open Sync stream")
		var sync mgmt.SyncResponse
		require.NoError(t, encryption.DecryptMessage(server, peer, message.GetBody(), &sync))
		turns := sync.GetNetbirdConfig().GetTurns()
		if len(turns) == 0 || turns[0].GetUser() == previous {
			continue
		}
		require.Len(t, turns, 1)
		credential := turns[0]
		parsed, err := stun.ParseURI(credential.GetHostConfig().GetUri())
		require.NoError(t, err)
		require.Equal(t, turnIP, parsed.Host)
		require.Equal(t, turnPort, parsed.Port)
		require.Equal(t, stun.SchemeTypeTURN, parsed.Scheme)
		require.Equal(t, stun.ProtoTypeUDP, parsed.Proto)
		require.NotEmpty(t, credential.GetPassword())
		return credential
	}
}

func TestNativeTURN(t *testing.T) {
	requireGuest(t)
	var cfg fixture
	require.NoError(t, json.Unmarshal(privateFile(t, *fixturePath), &cfg))
	testSTUN(t)
	stream, serverKey, peerKey := authorizedSync(t, cfg)
	initial := nextCredential(t, stream, serverKey, peerKey, "")
	assertUDPRoundTrip(t, initial)
	if !t.Failed() {
		fmt.Println("CASE_PASS turn_management_issued_allocation_and_udp_relay")
	}

	assertAuthorizationDenied(t, "invalid_credential", initial.GetUser(), "fixture-incorrect-credential")
	stamp, err := strconv.ParseInt(initial.GetUser(), 10, 64)
	require.NoError(t, err, "coturn REST username must carry its expiry timestamp")
	validUntil := time.Unix(stamp, 0)
	require.WithinDuration(t, time.Now().Add(12*time.Second), validUntil, 3*time.Second, "Management must use the configured 12s TTL")
	refreshed := nextCredential(t, stream, serverKey, peerKey, initial.GetUser())
	require.True(t, initial.GetPassword() != refreshed.GetPassword(), "renewal must issue a different credential")
	require.True(t, time.Now().Before(validUntil), "renewal must arrive before the previous credential expires")
	assertUDPRoundTrip(t, refreshed)

	time.Sleep(time.Until(validUntil.Add(time.Second)))
	assertAuthorizationDenied(t, "expired_credential", initial.GetUser(), initial.GetPassword())
	assertUDPRoundTrip(t, refreshed)
	if !t.Failed() {
		fmt.Println("CASE_PASS turn_refresh_before_expiry_and_old_credential_rejection")
	}
}
