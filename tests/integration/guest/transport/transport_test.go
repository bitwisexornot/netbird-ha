// transport_test.go|tests/integration/guest/transport/transport_test.go|rev 0.1.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build stage03_transport && linux

package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/management/server/cache"
	management "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/peerauth"
	signal "github.com/netbirdio/netbird/shared/signal/proto"
)

const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

var fixturePath = flag.String("fixture", "", "private JSON fixture file in the disposable guest")

type fixture struct {
	ManagementAddress string `json:"management_address"`
	SetupKeyFile      string `json:"setup_key_file"`
	RedisAddress      string `json:"redis_address"`
	RedisTLSAddress   string `json:"redis_tls_address"`
	RedisPasswordFile string `json:"redis_password_file"`
	RedisCAFile       string `json:"redis_ca_file"`
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	guard, err := os.Lstat("/run/netbird-ha-qemu-stage01")
	require.NoError(t, err, "require disposable guest marker")
	require.True(t, guard.Mode().IsRegular() && guard.Mode().Perm()&022 == 0 && guard.Sys().(*syscall.Stat_t).Uid == 0)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	virt, err := exec.CommandContext(ctx, "systemd-detect-virt", "--vm").Output()
	require.NoError(t, err)
	require.Contains(t, []string{"qemu", "kvm"}, strings.TrimSpace(string(virt)))
	var cfg fixture
	require.NotEmpty(t, *fixturePath)
	data, err := os.ReadFile(*fixturePath)
	require.NoError(t, err)
	require.LessOrEqual(t, len(data), 8192)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(&cfg))
	for _, addr := range []string{cfg.ManagementAddress, cfg.RedisAddress, cfg.RedisTLSAddress} {
		host, _, err := net.SplitHostPort(addr)
		require.NoError(t, err)
		require.Equal(t, "127.0.0.1", host, "use only the local fixture listener")
	}
	return cfg
}

func readPrivate(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular() && info.Mode().Perm()&077 == 0)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotEmpty(t, data)
	require.LessOrEqual(t, len(data), 512)
	return strings.TrimSpace(string(data))
}

type prefaceConn struct {
	net.Conn
	mu    sync.Mutex
	first []byte
	seen  *atomic.Bool
}

func (c *prefaceConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	remaining := len(preface) - len(c.first)
	if remaining > 0 {
		c.first = append(c.first, p[:min(n, remaining)]...)
		if string(c.first) == preface {
			c.seen.Store(true)
		}
	}
	return n, err
}

func assertREST(t *testing.T, ctx context.Context, address string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/api/instance", nil)
	require.NoError(t, err)
	resp, err := (&http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: false},
		Timeout:   4 * time.Second,
	}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, 1, resp.ProtoMajor)
}

func TestCombinedTransport(t *testing.T) {
	cfg := loadFixture(t)
	require.Equal(t, "1.86.0", grpc.Version)
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	var sawPreface atomic.Bool
	var dialer net.Dialer
	conn, err := grpc.NewClient("passthrough:///"+cfg.ManagementAddress,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, "tcp", address)
			if err != nil {
				return nil, err
			}
			return &prefaceConn{Conn: c, seen: &sawPreface}, nil
		}),
	)
	require.NoError(t, err)
	defer conn.Close()
	mgmt := management.NewManagementServiceClient(conn)
	reply, err := mgmt.GetServerKey(ctx, &management.Empty{})
	require.NoError(t, err)
	require.True(t, sawPreface.Load(), "real Management request must use the HTTP/2 connection preface")
	assertREST(t, ctx, cfg.ManagementAddress)
	serverKey, err := wgtypes.ParseKey(reply.GetKey())
	require.NoError(t, err)
	peer, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	pub, authKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	meta := &management.PeerSystemMeta{Hostname: "stage03-wire", GoOS: "linux", OS: "linux", Core: "linux"}
	syncRequest := &management.SyncRequest{Meta: meta}
	syncBody, err := encryption.EncryptMessage(serverKey, peer, syncRequest)
	require.NoError(t, err)
	syncEnvelope := &management.EncryptedMessage{WgPubKey: peer.PublicKey().String(), Body: syncBody}
	unknown, err := mgmt.Sync(ctx, syncEnvelope)
	require.NoError(t, err)
	_, err = unknown.Recv()
	require.Equal(t, codes.PermissionDenied, status.Code(err), "unenrolled peer must not obtain a network map")
	_, err = mgmt.Login(ctx, &management.EncryptedMessage{WgPubKey: peer.PublicKey().String(), Body: []byte("invalid")})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "reject malformed encrypted requests")
	encLogin, err := encryption.EncryptMessage(serverKey, peer, &management.LoginRequest{
		SetupKey: readPrivate(t, cfg.SetupKeyFile), Meta: meta, PeerKeys: &management.PeerKeys{AuthPubKey: pub},
	})
	require.NoError(t, err)
	loginMsg, err := mgmt.Login(ctx, &management.EncryptedMessage{WgPubKey: peer.PublicKey().String(), Body: encLogin})
	require.NoError(t, err)
	var login management.LoginResponse
	require.NoError(t, encryption.DecryptMessage(serverKey, peer, loginMsg.GetBody(), &login))
	require.NotEmpty(t, login.GetPeerConfig().GetAddress())
	token := login.GetNetbirdConfig().GetAuthToken()
	require.NotEmpty(t, token, "Management must issue bound Signal credentials")
	syncCtx, cancelSync := context.WithCancel(ctx)
	defer cancelSync()
	stream, err := mgmt.Sync(syncCtx, syncEnvelope)
	require.NoError(t, err)
	first, err := stream.Recv()
	require.NoError(t, err)
	var syncResp management.SyncResponse
	require.NoError(t, encryption.DecryptMessage(serverKey, peer, first.GetBody(), &syncResp))
	require.NotNil(t, syncResp.GetNetbirdConfig())
	testSignal(t, ctx, conn, peer, authKey, token)
	cancelSync()
	_, err = stream.Recv()
	require.Equal(t, codes.Canceled, status.Code(err))
	_, err = mgmt.IsHealthy(ctx, &management.Empty{})
	require.NoError(t, err, "canceling a stream must leave the multiplexed connection usable")
}

func testSignal(t *testing.T, ctx context.Context, conn *grpc.ClientConn, peer wgtypes.Key, key ed25519.PrivateKey, token []byte) {
	t.Helper()
	client := signal.NewSignalExchangeClient(conn)
	id := peer.PublicKey().String()
	proof, err := peerauth.SignProof(key, peerauth.ServiceSignal, token, "127.0.0.1", time.Now())
	require.NoError(t, err)
	auth := peerauth.MetadataPairs(token, proof)
	valid := metadata.AppendToOutgoingContext(ctx, auth...)
	badToken := bytes.Clone(token)
	badToken[len(badToken)-1] ^= 1
	bad := metadata.AppendToOutgoingContext(ctx, peerauth.MetadataPairs(badToken, proof)...)
	_, err = client.Send(bad, &signal.EncryptedMessage{Key: id, RemoteKey: id})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	streamCtx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(valid, signal.HeaderId, id))
	defer cancel()
	stream, err := client.ConnectStream(streamCtx)
	require.NoError(t, err)
	header, err := stream.Header()
	require.NoError(t, err)
	require.Equal(t, []string{"1"}, header.Get(signal.HeaderRegistered))
	for index := range 2 {
		payload := fmt.Sprintf("stage03-signal-%d", index)
		sealed, err := encryption.EncryptMessage(peer.PublicKey(), peer, &signal.Body{Payload: payload})
		require.NoError(t, err)
		_, err = client.Send(valid, &signal.EncryptedMessage{Key: id, RemoteKey: id, Body: sealed})
		require.NoError(t, err)
		got, err := stream.Recv()
		require.NoError(t, err)
		require.Equal(t, id, got.GetKey())
		require.Equal(t, id, got.GetRemoteKey())
		var decoded signal.Body
		require.NoError(t, encryption.DecryptMessage(peer.PublicKey(), peer, got.GetBody(), &decoded))
		require.Equal(t, payload, decoded.GetPayload())
	}
	cancel()
	_, err = stream.Recv()
	require.Equal(t, codes.Canceled, status.Code(err))
}

func TestRedisCacheTransport(t *testing.T) {
	cfg := loadFixture(t)
	require.Equal(t, "9.24.1", redis.Version())
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
	defer cancel()
	password := readPrivate(t, cfg.RedisPasswordFile)
	options := redis.Options{
		Addr: cfg.RedisAddress, Username: "stage03-probe", Password: password,
		DialTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, MaxRetries: -1,
	}
	client := redis.NewClient(&options)
	defer client.Close()
	require.NoError(t, client.Ping(ctx).Err())
	info, err := client.Info(ctx, "server").Result()
	require.NoError(t, err)
	require.Contains(t, info, "redis_version:8.12.2")
	clients, err := client.ClientList(ctx).Result()
	require.NoError(t, err)
	require.Contains(t, clients, "user=stage03-app", "actual Combined process must use the file-selected ACL")
	require.ErrorContains(t, client.Get(ctx, "outside-stage03-namespace").Err(), "NOPERM")

	wrong := options
	wrong.Password += "-wrong"
	unauthorized := redis.NewClient(&wrong)
	defer unauthorized.Close()
	require.ErrorContains(t, unauthorized.Ping(ctx).Err(), "WRONGPASS")

	pem, err := os.ReadFile(cfg.RedisCAFile)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(pem))
	tlsOptions := options
	tlsOptions.Addr = cfg.RedisTLSAddress
	tlsOptions.TLSConfig = &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	tlsClient := redis.NewClient(&tlsOptions)
	defer tlsClient.Close()
	require.NoError(t, tlsClient.Ping(ctx).Err())

	// Exercise the actual cache adapter entry point using the fixture file.
	redisURL := url.URL{Scheme: "redis", Host: cfg.RedisAddress, User: url.UserPassword(options.Username, password)}
	first, err := cache.NewStoreWithRedisURL(ctx, redisURL.String(), 5*time.Second, time.Second, 4)
	require.NoError(t, err)
	second, err := cache.NewStoreWithRedisURL(ctx, redisURL.String(), 5*time.Second, time.Second, 4)
	require.NoError(t, err)
	key := "nb-stage03:one-time"
	created, err := first.SetNX(ctx, key, "expected", 10*time.Second)
	require.NoError(t, err)
	require.True(t, created)
	created, err = second.SetNX(ctx, key, "conflict", 10*time.Second)
	require.NoError(t, err)
	require.False(t, created)
	ttl, err := tlsClient.PTTL(ctx, key).Result()
	require.NoError(t, err)
	require.Positive(t, ttl)
	payload, found, err := second.GetDel(ctx, key)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "expected", payload)
	_, found, err = first.GetDel(ctx, key)
	require.NoError(t, err)
	require.False(t, found)
}
