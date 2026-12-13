// signal_ha_test.go|tests/integration/guest/signalha/signal_ha_test.go|rev 0.1.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build stage04_signal && linux

package signalha

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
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
	"github.com/netbirdio/netbird/shared/peerauth"
	signal "github.com/netbirdio/netbird/shared/signal/proto"
)

var fixturePath = flag.String("fixture", "", "private fixture configuration in the QEMU guest")

const systemRedis = "netbird-stage04-redis"

type setting struct {
	Left              string `json:"left"`
	Right             string `json:"right"`
	SignalPort        int    `json:"signal_port"`
	RedisPort         int    `json:"redis_port"`
	RedisCredential   string `json:"redis_credential"`
	Issuer            string `json:"issuer"`
	PrimaryNamespace  string `json:"primary_namespace"`
	IsolatedNamespace string `json:"isolated_namespace"`
	LeaseSeconds      int    `json:"lease_seconds"`
	RedisConfig       string `json:"redis_config"`
	RedisBinary       string `json:"redis_binary"`
}

func load(t *testing.T) setting {
	t.Helper()
	marker, err := os.Lstat("/run/netbird-ha-qemu-stage01")
	require.NoError(t, err)
	require.True(t, marker.Mode().IsRegular() && marker.Mode().Perm()&022 == 0 &&
		marker.Sys().(*syscall.Stat_t).Uid == 0 && os.Geteuid() == 0)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	info, err := exec.CommandContext(ctx, "systemd-detect-virt", "--vm").Output()
	require.NoError(t, err)
	require.Contains(t, []string{"qemu", "kvm"}, strings.TrimSpace(string(info)))
	data, err := os.ReadFile(*fixturePath)
	require.NoError(t, err)
	require.LessOrEqual(t, len(data), 8192)
	var cfg setting
	require.NoError(t, json.Unmarshal(data, &cfg))
	for _, host := range []string{cfg.Left, cfg.Right} {
		addr, err := netip.ParseAddr(host)
		require.NoError(t, err)
		require.True(t, addr.Is4() && addr.IsPrivate())
	}
	require.NotEqual(t, cfg.Left, cfg.Right)
	return cfg
}

func endpoint(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

type peer struct {
	wg       wgtypes.Key
	proofKey ed25519.PrivateKey
	issued   []byte
}

func newPeer(t *testing.T, issuer ed25519.PrivateKey) peer {
	t.Helper()
	wg, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	token, err := peerauth.IssueEd25519Token(issuer, peerauth.Token{
		Expiry: time.Now().Add(8 * time.Minute), WGPub: wg.PublicKey(), AuthPub: pub,
	})
	require.NoError(t, err)
	return peer{wg: wg, proofKey: secret, issued: token}
}

func (p peer) id() string { return p.wg.PublicKey().String() }

type node struct {
	host   string
	client signal.SignalExchangeClient
}

func openNode(t *testing.T, host string, port int) node {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///"+endpoint(host, port),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return node{host: host, client: signal.NewSignalExchangeClient(conn)}
}

func (n node) authentication(t *testing.T, ctx context.Context, p peer) context.Context {
	t.Helper()
	proof, err := peerauth.SignProof(p.proofKey, peerauth.ServiceSignal, p.issued, n.host, time.Now())
	require.NoError(t, err)
	return metadata.AppendToOutgoingContext(ctx, peerauth.MetadataPairs(p.issued, proof)...)
}

func (n node) send(t *testing.T, from peer, to peer, payload string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	body, err := encryption.EncryptMessage(to.wg.PublicKey(), from.wg, &signal.Body{Payload: payload})
	require.NoError(t, err)
	_, err = n.client.Send(n.authentication(t, ctx, from), &signal.EncryptedMessage{
		Key: from.id(), RemoteKey: to.id(), Body: body,
	})
	return err
}

type received struct {
	msg *signal.EncryptedMessage
	err error
}

type session struct {
	cancel context.CancelFunc
	next   chan received
}

func (n node) open(t *testing.T, p peer, want codes.Code) *session {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	out := metadata.AppendToOutgoingContext(ctx, signal.HeaderId, p.id())
	if p.proofKey != nil {
		out = n.authentication(t, out, p)
	}
	stream, err := n.client.ConnectStream(out)
	require.NoError(t, err)
	type registration struct {
		headers metadata.MD
		err     error
	}
	registered := make(chan registration, 1)
	go func() {
		headers, err := stream.Header()
		if err == nil && len(headers.Get(signal.HeaderRegistered)) == 0 {
			_, err = stream.Recv()
		}
		registered <- registration{headers, err}
	}()
	select {
	case resp := <-registered:
		require.Equal(t, want, status.Code(resp.err), "Signal stream registration status: %v", resp.err)
		if want == codes.OK {
			require.Equal(t, []string{"1"}, resp.headers.Get(signal.HeaderRegistered))
		}
	case <-time.After(7 * time.Second):
		cancel()
		t.Fatal("Signal stream did not confirm or refuse registration within its deadline")
	}
	if want != codes.OK {
		cancel()
		return nil
	}
	inbox := make(chan received, 4)
	go func() {
		for {
			msg, err := stream.Recv()
			select {
			case inbox <- received{msg, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return &session{cancel: cancel, next: inbox}
}

func expectMessage(t *testing.T, s *session, from peer, to peer, wanted string) {
	t.Helper()
	select {
	case result := <-s.next:
		require.NoError(t, result.err)
		require.Equal(t, from.id(), result.msg.GetKey())
		require.Equal(t, to.id(), result.msg.GetRemoteKey())
		var plain signal.Body
		require.NoError(t, encryption.DecryptMessage(from.wg.PublicKey(), to.wg, result.msg.GetBody(), &plain))
		require.Equal(t, wanted, plain.GetPayload())
	case <-time.After(5 * time.Second):
		t.Fatal("authenticated cross-instance message was not delivered within its deadline")
	}
}

func expectNoMessage(t *testing.T, s *session) {
	t.Helper()
	select {
	case result := <-s.next:
		t.Fatalf("isolated recipient received a message or terminated: %v", result.err)
	case <-time.After(800 * time.Millisecond):
	}
}

func expectClosed(t *testing.T, s *session, within time.Duration) {
	t.Helper()
	select {
	case result := <-s.next:
		require.Error(t, result.err, "prior stream must terminate and carry no data")
	case <-time.After(within):
		t.Fatal("prior Signal stream did not terminate")
	}
}

func redisKey(parts ...string) string {
	encoded := make([]string, 0, len(parts))
	for _, part := range parts {
		encoded = append(encoded, base64.RawURLEncoding.EncodeToString([]byte(part)))
	}
	return "netbird:ha:v1:" + strings.Join(encoded, ":")
}

func leaseKey(namespace string, p peer) string { return redisKey(namespace, "signal", "peer", p.id()) }

func registryTTL(t *testing.T, r *redis.Client, entry string) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	d, err := r.PTTL(ctx, entry).Result()
	require.NoError(t, err)
	return d
}

func readyStatus(ctx context.Context, host string, port int) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+endpoint(host, port)+"/health/signal-ha", nil)
	if err != nil {
		return 0
	}
	resp, err := (&http.Client{Timeout: time.Second}).Do(req)
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func requireReady(t *testing.T, host string, port int, want int) {
	t.Helper()
	require.Eventually(t, func() bool {
		return readyStatus(t.Context(), host, port) == want
	}, 8*time.Second, 120*time.Millisecond, "Signal %s readiness must be %d", host, want)
}

func sh(t *testing.T, words ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, words[0], words[1:]...).CombinedOutput()
	require.NoError(t, err, "fixture action %s: %s", words[0], out)
}

func remote(t *testing.T, cfg setting, operation string) {
	t.Helper()
	sh(t, "ssh", "-n", "-T", "-F", "/dev/null", "-i", "/home/netbirdlab/.ssh/fixture-peer-key",
		"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
		"-o", "ConnectTimeout=4", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=/home/netbirdlab/.ssh/fixture-peer-known-hosts",
		"-o", "GlobalKnownHostsFile=/dev/null", "netbirdlab@"+cfg.Right, operation)
}

func checkCompat(t *testing.T, n node) {
	t.Helper()
	compat := openNode(t, n.host, 10000)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err := compat.client.Send(ctx, &signal.EncryptedMessage{RemoteKey: "dummy"})
	require.NoError(t, err, "standalone legacy health sentinel on compatibility listener")
}

func pass(name string) { fmt.Printf("CASE_PASS %s\n", name) }

func TestSignalQEMUPair(t *testing.T) {
	cfg := load(t)
	issuer, err := peerauth.LoadSigningKeyFile(cfg.Issuer)
	require.NoError(t, err)
	private, err := os.ReadFile(cfg.RedisCredential)
	require.NoError(t, err)
	r := redis.NewClient(&redis.Options{
		Addr: endpoint(cfg.Left, cfg.RedisPort), Username: "stage04", Password: strings.TrimSpace(string(private)),
		DialTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: time.Second,
	})
	t.Cleanup(func() { _ = r.Close() })
	left, right := openNode(t, cfg.Left, cfg.SignalPort), openNode(t, cfg.Right, cfg.SignalPort)
	for _, n := range []node{left, right} {
		requireReady(t, n.host, cfg.SignalPort, http.StatusNoContent)
		checkCompat(t, n)
	}
	pass("signal_native_independent_compatibility_listeners")

	a, b := newPeer(t, issuer), newPeer(t, issuer)
	leftStream, rightStream := left.open(t, a, codes.OK), right.open(t, b, codes.OK)
	right.open(t, peer{wg: a.wg}, codes.Unauthenticated)
	require.Positive(t, registryTTL(t, r, leaseKey(cfg.PrimaryNamespace, a)))
	require.Positive(t, registryTTL(t, r, leaseKey(cfg.PrimaryNamespace, b)))
	require.NoError(t, left.send(t, a, b, "left-to-right"))
	expectMessage(t, rightStream, a, b, "left-to-right")
	require.NoError(t, right.send(t, b, a, "right-to-left"))
	expectMessage(t, leftStream, b, a, "right-to-left")
	pass("signal_authenticated_cross_guest_delivery")

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	inbox := redisKey(cfg.PrimaryNamespace, "signal", "inbox", "right")
	count, err := r.Publish(ctx, inbox, "invalid-signal-envelope").Result()
	cancel()
	require.NoError(t, err)
	require.Positive(t, count, "invalid fixture must reach the isolated bus subscriber")
	expectNoMessage(t, rightStream)
	require.NoError(t, left.send(t, a, b, "valid-after-invalid"))
	expectMessage(t, rightStream, a, b, "valid-after-invalid")
	pass("signal_envelope_rejected_then_valid_delivered")

	takeover := right.open(t, a, codes.OK)
	expectClosed(t, leftStream, 7*time.Second)
	leftStream.cancel()
	stable := newPeer(t, issuer)
	stableStream := left.open(t, stable, codes.OK)
	require.NoError(t, left.send(t, stable, a, "replacement"))
	expectMessage(t, takeover, stable, a, "replacement")
	owner, err := r.Get(t.Context(), leaseKey(cfg.PrimaryNamespace, a)).Result()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(owner, "A:"+base64.RawURLEncoding.EncodeToString([]byte("right"))+":"))
	pass("signal_takeover_and_late_disconnect")

	remote(t, cfg, "stop")
	remote(t, cfg, "isolated")
	right = openNode(t, cfg.Right, cfg.SignalPort)
	isolated := newPeer(t, issuer)
	isolatedStream := right.open(t, isolated, codes.OK)
	require.Positive(t, registryTTL(t, r, leaseKey(cfg.IsolatedNamespace, isolated)))
	require.Negative(t, registryTTL(t, r, leaseKey(cfg.PrimaryNamespace, isolated)))
	require.NoError(t, left.send(t, stable, isolated, "wrong-namespace"))
	expectNoMessage(t, isolatedStream)
	require.NoError(t, right.send(t, isolated, isolated, "isolated-local"))
	expectMessage(t, isolatedStream, isolated, isolated, "isolated-local")
	remote(t, cfg, "stop")
	remote(t, cfg, "start")
	right = openNode(t, cfg.Right, cfg.SignalPort)
	pass("signal_namespace_isolation")

	dead := newPeer(t, issuer)
	deadStream := right.open(t, dead, codes.OK)
	require.Positive(t, registryTTL(t, r, leaseKey(cfg.PrimaryNamespace, dead)))
	remote(t, cfg, "crash")
	expectClosed(t, deadStream, 4*time.Second)
	require.Eventually(t, func() bool {
		ttl, err := r.PTTL(t.Context(), leaseKey(cfg.PrimaryNamespace, dead)).Result()
		return err == nil && ttl < 0
	}, time.Duration(cfg.LeaseSeconds+4)*time.Second, 120*time.Millisecond)
	require.Positive(t, registryTTL(t, r, leaseKey(cfg.PrimaryNamespace, stable)))
	require.NoError(t, left.send(t, stable, stable, "survivor"))
	expectMessage(t, stableStream, stable, stable, "survivor")
	remote(t, cfg, "bad")
	remote(t, cfg, "start")
	right = openNode(t, cfg.Right, cfg.SignalPort)
	rejoined := right.open(t, dead, codes.OK)
	require.NoError(t, left.send(t, stable, dead, "after-crash"))
	expectMessage(t, rejoined, stable, dead, "after-crash")
	pass("signal_dead_peer_expiry_live_peer_renewal_and_failed_start")

	local := newPeer(t, issuer)
	localStream := left.open(t, local, codes.OK)
	sh(t, "systemctl", "stop", systemRedis)
	requireReady(t, cfg.Left, cfg.SignalPort, http.StatusServiceUnavailable)
	requireReady(t, cfg.Right, cfg.SignalPort, http.StatusServiceUnavailable)
	require.NoError(t, left.send(t, stable, local, "outage-local"))
	expectMessage(t, localStream, stable, local, "outage-local")
	require.Equal(t, codes.Unavailable, status.Code(left.send(t, stable, dead, "outage-remote")))
	right.open(t, newPeer(t, issuer), codes.Unavailable)
	pass("signal_redis_loss_local_only_readiness_and_no_new_claims")

	expiration := time.Duration(cfg.LeaseSeconds+3) * time.Second
	expectClosed(t, localStream, expiration)
	expectClosed(t, stableStream, expiration)
	expectClosed(t, rejoined, expiration)
	requireReady(t, cfg.Left, cfg.SignalPort, http.StatusServiceUnavailable)
	require.Equal(t, codes.Unavailable, status.Code(left.send(t, stable, local, "expired-local")))
	pass("signal_outage_expires_local_and_remote_leases")

	sh(t, "systemd-run", "--quiet", "--unit", systemRedis, "--property=Type=exec",
		"--property=TimeoutStopSec=6s", "--property=RuntimeMaxSec=420s", "--", cfg.RedisBinary, cfg.RedisConfig)
	requireReady(t, cfg.Left, cfg.SignalPort, http.StatusNoContent)
	requireReady(t, cfg.Right, cfg.SignalPort, http.StatusNoContent)
	stableStream = left.open(t, stable, codes.OK)
	rejoined = right.open(t, dead, codes.OK)
	require.NoError(t, right.send(t, dead, stable, "remote-reconnected"))
	expectMessage(t, stableStream, dead, stable, "remote-reconnected")
	pass("signal_redis_recovery_and_reconnect")

	graceful := time.Now()
	remote(t, cfg, "stop")
	expectClosed(t, rejoined, 4*time.Second)
	require.Negative(t, registryTTL(t, r, leaseKey(cfg.PrimaryNamespace, dead)))
	require.Less(t, time.Since(graceful), time.Duration(cfg.LeaseSeconds)*time.Second)
	pass("signal_graceful_shutdown_releases_registration")

	remote(t, cfg, "combined")
	right = openNode(t, cfg.Right, cfg.SignalPort)
	requireReady(t, cfg.Right, cfg.SignalPort, http.StatusNoContent)
	combinedPeer := right.open(t, b, codes.OK)
	require.NoError(t, left.send(t, stable, b, "standalone-to-combined"))
	expectMessage(t, combinedPeer, stable, b, "standalone-to-combined")
	require.NoError(t, right.send(t, b, stable, "combined-to-standalone"))
	expectMessage(t, stableStream, b, stable, "combined-to-standalone")
	pass("signal_combined_and_standalone_bidirectional")
}
