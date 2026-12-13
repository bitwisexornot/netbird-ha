// management_ha_test.go|tests/integration/guest/managementha/management_ha_test.go|rev 0.1.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build stage05_management && linux

package managementha

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	protobuf "github.com/golang/protobuf/proto"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/encryption"
	mgmt "github.com/netbirdio/netbird/shared/management/proto"
)

var fixturePath = flag.String("fixture", "", "private fixture configuration in the QEMU guest")

type fixture struct {
	Left       string `json:"left"`
	Right      string `json:"right"`
	RightIP    string `json:"right_ip"`
	TokenFile  string `json:"token_file"`
	DSNFile    string `json:"postgres_dsn_file"`
	Script     string `json:"script"`
	ConfigFile string `json:"fixture"`
}

func load(t *testing.T) fixture {
	t.Helper()
	marker, err := os.Lstat("/run/netbird-ha-qemu-stage01")
	require.NoError(t, err)
	require.True(t, marker.Mode().IsRegular() && marker.Mode().Perm()&022 == 0 &&
		marker.Sys().(*syscall.Stat_t).Uid == 0 && os.Geteuid() == 0)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "systemd-detect-virt", "--vm").Output()
	require.NoError(t, err)
	require.Contains(t, []string{"qemu", "kvm"}, strings.TrimSpace(string(data)))
	var cfg fixture
	require.NoError(t, json.Unmarshal([]byte(readPrivate(t, *fixturePath)), &cfg))
	for _, endpoint := range []string{cfg.Left, cfg.Right} {
		u, err := url.Parse(endpoint)
		require.NoError(t, err)
		addr, err := netip.ParseAddr(u.Hostname())
		require.NoError(t, err)
		require.True(t, addr.Is4() && addr.IsPrivate() && u.Scheme == "http" && u.Path == "")
	}
	require.NotEqual(t, cfg.Left, cfg.Right)
	return cfg
}

func readPrivate(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0 && info.Size() < 16<<10)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return strings.TrimSpace(string(data))
}

type node struct {
	endpoint string
	http     *http.Client
	mgmt     mgmt.ManagementServiceClient
	token    string
}

func newNode(t *testing.T, endpoint, token string) node {
	t.Helper()
	u, err := url.Parse(endpoint)
	require.NoError(t, err)
	conn, err := grpc.NewClient("passthrough:///"+u.Host, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return node{endpoint: endpoint, http: &http.Client{
		Timeout: 8 * time.Second, Transport: &http.Transport{},
	}, mgmt: mgmt.NewManagementServiceClient(conn), token: token}
}

func (n node) rest(t *testing.T, method, path string, input, output any) {
	t.Helper()
	var body []byte
	if input != nil {
		var err error
		body, err = json.Marshal(input)
		require.NoError(t, err)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, n.endpoint+path, bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+n.token)
	req.Header.Set("Content-Type", "application/json")
	reply, err := n.http.Do(req)
	require.NoError(t, err, "Management %s %s", method, path)
	defer reply.Body.Close()
	require.GreaterOrEqual(t, reply.StatusCode, 200, "Management %s %s", method, path)
	require.Less(t, reply.StatusCode, 300, "Management %s %s", method, path)
	if output != nil {
		require.NoError(t, json.NewDecoder(io.LimitReader(reply.Body, 1<<20)).Decode(output))
	}
}

type peer struct {
	key      wgtypes.Key
	auth     ed25519.PublicKey
	hostname string
}

func newPeer(t *testing.T, hostname string) peer {
	t.Helper()
	secret, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	auth, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return peer{key: secret, auth: auth, hostname: hostname}
}

func (p peer) meta() *mgmt.PeerSystemMeta {
	return &mgmt.PeerSystemMeta{Hostname: p.hostname, GoOS: "linux", OS: "linux", Core: "linux"}
}

func (p peer) public() string { return p.key.PublicKey().String() }

func (n node) enclose(t *testing.T, ctx context.Context, p peer, message protobuf.Message) (*mgmt.EncryptedMessage, wgtypes.Key) {
	t.Helper()
	server, err := n.mgmt.GetServerKey(ctx, &mgmt.Empty{})
	require.NoError(t, err, "read public Management server key")
	key, err := wgtypes.ParseKey(server.GetKey())
	require.NoError(t, err)
	body, err := encryption.EncryptMessage(key, p.key, message)
	require.NoError(t, err)
	return &mgmt.EncryptedMessage{WgPubKey: p.public(), Body: body}, key
}

func (n node) login(t *testing.T, p peer, setup string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Second)
	defer cancel()
	msg, key := n.enclose(t, ctx, p, &mgmt.LoginRequest{SetupKey: setup, Meta: p.meta(),
		PeerKeys: &mgmt.PeerKeys{AuthPubKey: p.auth},
	})
	reply, err := n.mgmt.Login(ctx, msg)
	if err != nil {
		return "", err
	}
	var result mgmt.LoginResponse
	require.NoError(t, encryption.DecryptMessage(key, p.key, reply.GetBody(), &result))
	address := result.GetPeerConfig().GetAddress()
	require.NotEmpty(t, address, "encrypted Login omitted the overlay address")
	return address, nil
}

type streamEvent struct {
	network *mgmt.NetworkMap
	err     error
}

type stream struct {
	events chan streamEvent
	cancel context.CancelFunc
}

func (n node) sync(t *testing.T, p peer) (*stream, *mgmt.NetworkMap) {
	t.Helper()
	authCtx, stop := context.WithTimeout(t.Context(), 6*time.Second)
	defer stop()
	msg, key := n.enclose(t, authCtx, p, &mgmt.SyncRequest{Meta: p.meta()})
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	rpc, err := n.mgmt.Sync(ctx, msg)
	require.NoError(t, err)
	s := &stream{events: make(chan streamEvent, 16), cancel: cancel}
	go func() {
		for {
			reply, err := rpc.Recv()
			event := streamEvent{err: err}
			if err == nil {
				var result mgmt.SyncResponse
				event.err = encryption.DecryptMessage(key, p.key, reply.GetBody(), &result)
				event.network = result.GetNetworkMap()
			}
			select {
			case s.events <- event:
			case <-ctx.Done():
				return
			}
			if event.err != nil {
				return
			}
		}
	}()
	return s, s.await(t, 15*time.Second, func(network *mgmt.NetworkMap) bool { return network.GetPeerConfig() != nil })
}

func (s *stream) await(t *testing.T, within time.Duration, matches func(*mgmt.NetworkMap) bool) *mgmt.NetworkMap {
	t.Helper()
	timer := time.NewTimer(within)
	defer timer.Stop()
	for {
		select {
		case event := <-s.events:
			require.NoError(t, event.err, "Management stream closed before the expected durable update")
			if event.network != nil && matches(event.network) {
				return event.network
			}
		case <-timer.C:
			t.Fatal("Management stream did not deliver the expected durable view")
		}
	}
}

func (s *stream) closed(t *testing.T) {
	t.Helper()
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	for {
		select {
		case event := <-s.events:
			if event.err != nil {
				return
			}
		case <-timer.C:
			t.Fatal("prior Management stream stayed live after replacement claimed ownership")
		}
	}
}

func (s *stream) assertIsolated(t *testing.T, peers ...peer) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case event := <-s.events:
			require.NoError(t, event.err, "unrelated stream closed during targeted update")
			for _, p := range peers {
				require.False(t, includes(event.network, p), "targeted policy leaked to an unrelated peer")
			}
		case <-timer.C:
			return
		}
	}
}

func includes(network *mgmt.NetworkMap, p peer) bool {
	for _, list := range [][]*mgmt.RemotePeerConfig{network.GetRemotePeers(), network.GetOfflinePeers()} {
		for _, other := range list {
			if other.GetWgPubKey() == p.public() {
				return true
			}
		}
	}
	return false
}

type policy struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

func policyPayload(name, source, target string, enabled bool) map[string]any {
	return map[string]any{
		"name": name, "enabled": enabled,
		"rules": []map[string]any{{
			"name": name, "enabled": true, "bidirectional": true, "protocol": "all",
			"sources": []string{source}, "destinations": []string{target}, "action": "accept",
		}},
	}
}

func (n node) group(t *testing.T, name string) string {
	t.Helper()
	var result struct {
		ID string `json:"id"`
	}
	n.rest(t, http.MethodPost, "/api/groups", map[string]any{"name": name, "peers": []string{}}, &result)
	require.NotEmpty(t, result.ID)
	return result.ID
}

func (n node) disableDefault(t *testing.T) {
	t.Helper()
	var policies []policy
	n.rest(t, http.MethodGet, "/api/policies", nil, &policies)
	for _, item := range policies {
		if item.Name == "Default" {
			var groups []struct {
				Name string `json:"name"`
				ID   string `json:"id"`
			}
			n.rest(t, http.MethodGet, "/api/groups", nil, &groups)
			for _, group := range groups {
				if group.Name == "All" {
					n.rest(t, http.MethodPut, "/api/policies/"+item.ID, policyPayload(item.Name, group.ID, group.ID, false), nil)
					return
				}
			}
		}
	}
	t.Fatal("current account lacks the standard default policy and All group")
}

func (n node) setupKey(t *testing.T, name string, group ...string) string {
	t.Helper()
	if group == nil {
		group = []string{}
	}
	var result struct {
		Key string `json:"key"`
	}
	n.rest(t, http.MethodPost, "/api/setup-keys", map[string]any{
		"name": name, "type": "one-off", "expires_in": 900, "usage_limit": 1, "auto_groups": group,
	}, &result)
	require.NotEmpty(t, result.Key)
	return result.Key
}

func (n node) peerID(t *testing.T, addr string) string {
	t.Helper()
	var peers []struct {
		Address string `json:"ip"`
		ID      string `json:"id"`
	}
	n.rest(t, http.MethodGet, "/api/peers", nil, &peers)
	want := strings.SplitN(addr, "/", 2)[0]
	for _, current := range peers {
		if current.Address == want {
			require.NotEmpty(t, current.ID)
			return current.ID
		}
	}
	t.Fatal("overlay address is absent from the durable Management peer API")
	return ""
}

func assertPolicySQL(t *testing.T, dsn, policyID string, enabled bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	require.True(t, err == nil, "open the isolated fixture SQL check")
	defer conn.Close(ctx)
	var actual bool
	err = conn.QueryRow(ctx, "SELECT enabled FROM policies WHERE id = $1", policyID).Scan(&actual)
	require.NoError(t, err, "durable policy readback")
	require.Equal(t, enabled, actual)
}

func (c fixture) change(t *testing.T, action string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	err := exec.CommandContext(ctx, "/usr/bin/python3", c.Script, "--config", c.ConfigFile,
		"local-control", action).Run()
	require.NoError(t, err, "Management dependency action %s", action)
}

func pass(name string) { fmt.Printf("CASE_PASS %s\n", name) }

func TestManagementPair(t *testing.T) {
	cfg := load(t)
	token, dsn := readPrivate(t, cfg.TokenFile), readPrivate(t, cfg.DSNFile)
	left, right := newNode(t, cfg.Left, token), newNode(t, cfg.Right, token)
	left.disableDefault(t)
	source, target, unrelated := left.group(t, "stage05-source"), left.group(t, "stage05-target"), left.group(t, "stage05-unrelated")
	laptop, server, isolated := newPeer(t, "stage05-laptop"), newPeer(t, "stage05-server"), newPeer(t, "stage05-isolated")
	for _, enroll := range []struct {
		n     node
		p     peer
		group string
	}{{left, laptop, source}, {right, server, target}, {right, isolated, unrelated}} {
		_, err := enroll.n.login(t, enroll.p, left.setupKey(t, enroll.p.hostname, enroll.group))
		require.NoError(t, err, "encrypted enrollment")
	}
	old, oldInitial := left.sync(t, laptop)
	require.NotEmpty(t, oldInitial.GetPeerConfig().GetAddress())
	laptopAddress := oldInitial.GetPeerConfig().GetAddress()
	laptopID := left.peerID(t, laptopAddress)
	targetStream, targetInitial := right.sync(t, server)
	isolatedStream, isolatedInitial := right.sync(t, isolated)
	require.False(t, includes(targetInitial, laptop))
	require.False(t, includes(isolatedInitial, laptop))
	require.False(t, includes(isolatedInitial, server))

	const name = "stage05-targeted-wire-policy"
	var selected policy
	left.rest(t, http.MethodPost, "/api/policies", policyPayload(name, source, target, true), &selected)
	require.NotEmpty(t, selected.ID)
	assertPolicySQL(t, dsn, selected.ID, true)
	applied := targetStream.await(t, 15*time.Second, func(view *mgmt.NetworkMap) bool {
		return view.GetSerial() > targetInitial.GetSerial() && includes(view, laptop)
	})
	require.False(t, includes(applied, isolated))
	isolatedStream.assertIsolated(t, laptop, server)
	pass("management_real_rest_postgres_and_established_stream_propagation")

	address, err := right.login(t, laptop, "")
	require.NoError(t, err)
	require.Equal(t, laptopAddress, address)
	replacement, replacementInitial := right.sync(t, laptop)
	require.Equal(t, laptopAddress, replacementInitial.GetPeerConfig().GetAddress())
	require.Equal(t, laptopID, right.peerID(t, laptopAddress))
	require.True(t, includes(replacementInitial, server))
	old.closed(t)
	old.cancel()
	cfg.change(t, "management-stop")
	right.rest(t, http.MethodPut, "/api/policies/"+selected.ID, policyPayload(name, source, target, false), nil)
	assertPolicySQL(t, dsn, selected.ID, false)
	failedOver := replacement.await(t, 16*time.Second, func(view *mgmt.NetworkMap) bool {
		return view.GetSerial() > replacementInitial.GetSerial() && !includes(view, server)
	})
	cfg.change(t, "management-start")
	left = newNode(t, cfg.Left, token)
	pass("management_stale_stream_failover_stable_identity_fresh_replacement_updates")

	once := right.setupKey(t, "stage05-redis-fault-one-use")
	cfg.change(t, "redis-stop")
	left.rest(t, http.MethodPut, "/api/policies/"+selected.ID, policyPayload(name, source, target, true), nil)
	redisDown := replacement.await(t, 16*time.Second, func(view *mgmt.NetworkMap) bool {
		return view.GetSerial() > failedOver.GetSerial() && includes(view, server)
	})
	require.False(t, includes(redisDown, isolated))
	assertPolicySQL(t, dsn, selected.ID, true)
	_, err = right.login(t, laptop, "")
	require.Equal(t, codes.Unavailable, status.Code(err), "existing login must fail closed while admission is unavailable")
	newcomer := newPeer(t, "stage05-one-use")
	_, err = right.login(t, newcomer, once)
	require.Equal(t, codes.Unavailable, status.Code(err), "new login must fail closed while admission is unavailable")
	cfg.change(t, "redis-start")
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, e := right.mgmt.IsHealthy(ctx, &mgmt.Empty{})
		return e == nil
	}, 8*time.Second, 150*time.Millisecond)
	_, err = right.login(t, newcomer, once)
	require.NoError(t, err, "retry must succeed using the prior unconsumed setup key")
	_, err = left.login(t, newPeer(t, "stage05-one-use-rejected"), once)
	require.Error(t, err, "a second replica must reject the consumed setup key")
	pass("management_redis_disturbance_durable_map_and_one_use_recovery")

	cfg.change(t, "pg-stop")
	_, err = right.login(t, laptop, "")
	require.Error(t, err, "PostgreSQL failure must not return an authorized login")
	cfg.change(t, "pg-start")
	address, err = right.login(t, laptop, "")
	require.NoError(t, err, "PostgreSQL recovery must allow existing peer login")
	require.Equal(t, laptopAddress, address)
	newStream, recovering := right.sync(t, laptop)
	require.True(t, includes(recovering, server))
	assertPolicySQL(t, dsn, selected.ID, true)
	left.rest(t, http.MethodPut, "/api/policies/"+selected.ID, policyPayload(name, source, target, false), nil)
	newStream.await(t, 16*time.Second, func(view *mgmt.NetworkMap) bool {
		return view.GetSerial() > recovering.GetSerial() && !includes(view, server)
	})
	pass("management_postgres_outage_safe_login_and_durable_recovery")
}
