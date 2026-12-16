// main.go|tests/integration/guest/revisionpeer/main.go|rev 1.0.0

//go:build linux

// Command revisionpeer exercises the protected Management protocol in a
// disposable QEMU guest. Only synthetic credentials and loopback are accepted.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/protoadapt"

	"github.com/bitwisexornot/netbranch/encryption"
	mgmt "github.com/bitwisexornot/netbranch/shared/management/proto"
)

const timeout = 25 * time.Second

var errUnexpectedResult = errors.New("unexpected protocol result")

type probe struct {
	client      mgmt.ManagementServiceClient
	key, server wgtypes.Key
}

// Only return case labels and gRPC status names. No protocol objects, token
// values, peer identifiers or untrusted status text go into the test log.
func check(name string, ok bool, err error) {
	outcome := "PASS"
	if !ok {
		outcome = "FAIL"
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"case": "peer_" + name, "result": outcome, "status": status.Code(err).String()})
	if !ok {
		os.Exit(1)
	}
}

func denied(err error) bool {
	return status.Code(err) == codes.Unauthenticated || status.Code(err) == codes.PermissionDenied
}

func credential(path string) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil || !filepath.IsAbs(path) {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, 7170))
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(b))
	if len(s) > 7168 || strings.Count(s, ".") != 2 {
		return ""
	}
	return s
}

func (p *probe) seal(msg protoadapt.MessageV1) *mgmt.EncryptedMessage {
	body, err := encryption.EncryptMessage(p.server, p.key, msg)
	if err != nil {
		check("seal", false, err)
	}
	return &mgmt.EncryptedMessage{WgPubKey: p.key.PublicKey().String(), Body: body}
}

func (p *probe) open(in *mgmt.EncryptedMessage, msg protoadapt.MessageV1) error {
	if in.GetWgPubKey() != p.server.String() {
		return errUnexpectedResult
	}
	return encryption.DecryptMessage(p.server, p.key, in.GetBody(), msg)
}

func (p *probe) login(ctx context.Context, req *mgmt.LoginRequest) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := p.client.Login(ctx, p.seal(req))
	if err != nil {
		return time.Time{}, err
	}
	var resp mgmt.LoginResponse
	if err := p.open(out, &resp); err != nil {
		return time.Time{}, err
	}
	if resp.PeerConfig == nil || !resp.SessionExpiresAt.IsValid() {
		return time.Time{}, errUnexpectedResult
	}
	return resp.SessionExpiresAt.AsTime(), nil
}

func (p *probe) extend(ctx context.Context, req *mgmt.ExtendAuthSessionRequest) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := p.client.ExtendAuthSession(ctx, p.seal(req))
	if err != nil {
		return time.Time{}, err
	}
	var resp mgmt.ExtendAuthSessionResponse
	if err := p.open(out, &resp); err != nil {
		return time.Time{}, err
	}
	if !resp.SessionExpiresAt.IsValid() {
		return time.Time{}, errUnexpectedResult
	}
	return resp.SessionExpiresAt.AsTime(), nil
}

func (p *probe) receipt(ctx context.Context, id, kind string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req := &mgmt.ReceiptStatusRequest{IdentityProtocol: 1, OperationId: id, Kind: kind}
	out, err := p.client.ReceiptStatus(ctx, p.seal(req))
	if err != nil {
		return time.Time{}, err
	}
	var resp mgmt.ReceiptStatusResponse
	if err := p.open(out, &resp); err != nil {
		return time.Time{}, err
	}
	if !resp.Committed || !resp.SessionExpiresAt.IsValid() {
		return time.Time{}, errUnexpectedResult
	}
	return resp.SessionExpiresAt.AsTime(), nil
}

func (p *probe) initialSync(ctx context.Context, meta *mgmt.PeerSystemMeta) (mgmt.ManagementService_SyncClient, *mgmt.SyncResponse, error) {
	stream, err := p.client.Sync(ctx, p.seal(&mgmt.SyncRequest{Meta: meta}))
	if err != nil {
		return nil, nil, err
	}
	out, err := stream.Recv()
	if err != nil {
		return nil, nil, err
	}
	resp := new(mgmt.SyncResponse)
	if err := p.open(out, resp); err != nil {
		return nil, nil, err
	}
	return stream, resp, nil
}

func main() {
	address := flag.String("address", "127.0.0.1:18080", "loopback Management address inside QEMU")
	first := flag.String("first", "", "synthetic first CLI JWT, absolute protected path")
	second := flag.String("second", "", "synthetic second CLI JWT, absolute protected path")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	vm, err := exec.CommandContext(ctx, "/usr/bin/systemd-detect-virt", "--vm").Output()
	addr, parseErr := netip.ParseAddrPort(*address)
	check("guest", err == nil && strings.TrimSpace(string(vm)) == "qemu" && parseErr == nil && addr.Addr().IsLoopback() &&
		addr.Port() > 0 && os.Geteuid() == 0 && flag.NArg() == 0, err)
	one, two := credential(*first), credential(*second)
	check("input", one != "" && two != "" && one != two, nil)
	conn, err := grpc.NewClient("passthrough:///"+addr.String(), grpc.WithNoProxy(),
		grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry())
	check("loopback", err == nil, err)
	defer conn.Close()
	p := probe{client: mgmt.NewManagementServiceClient(conn)}
	keyCtx, stop := context.WithTimeout(ctx, timeout)
	resp, err := p.client.GetServerKey(keyCtx, &mgmt.Empty{})
	stop()
	check("get_server_key", err == nil, err)
	p.server, err = wgtypes.ParseKey(resp.GetKey())
	check("server_transport_key", err == nil && p.server != (wgtypes.Key{}), err)
	p.key, err = wgtypes.GeneratePrivateKey()
	check("wireguard", err == nil, err)
	auth, _, err := ed25519.GenerateKey(rand.Reader)
	check("peer_auth", err == nil, err)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	check("ssh_identity", err == nil, err)
	sshKey, err := ssh.NewPublicKey(pub)
	check("ssh_public", err == nil, err)
	meta := &mgmt.PeerSystemMeta{Hostname: "revision-peer", GoOS: "linux", OS: "Debian", Platform: "amd64",
		Kernel: "linux", OSVersion: "13", NetbranchVersion: "0.85.1"}
	req := &mgmt.LoginRequest{IdentityProtocol: 1, Meta: meta, PeerKeys: &mgmt.PeerKeys{
		WgPubKey: []byte(p.key.PublicKey().String()), AuthPubKey: auth, SshPubKey: ssh.MarshalAuthorizedKey(sshKey)}}
	_, err = p.login(ctx, req)
	check("unregistered_without_credential", denied(err), err)
	original := proto.Clone(req).(*mgmt.LoginRequest)
	original.OperationId, original.JwtToken = uuid.NewString(), one
	deadline, err := p.login(ctx, original)
	check("register", err == nil && deadline.After(time.Now()) && deadline.Before(time.Now().Add(time.Hour)), err)
	retry, err := p.login(ctx, original)
	check("receipt_readback", err == nil && retry.Equal(deadline), err)
	registered, err := p.receipt(ctx, original.OperationId, "register")
	check("status_registration", err == nil && registered.Equal(deadline), err)
	_, err = p.receipt(ctx, original.OperationId, "extend")
	check("status_wrong_kind", denied(err), err)
	other := p
	other.key, err = wgtypes.GeneratePrivateKey()
	check("status_other_key", err == nil, err)
	_, err = other.receipt(ctx, original.OperationId, "register")
	check("status_foreign_peer", denied(err), err)
	changed := proto.Clone(original).(*mgmt.LoginRequest)
	changed.Meta.Hostname = "changed"
	_, err = p.login(ctx, changed)
	check("intent_conflict", denied(err), err)
	changed = proto.Clone(original).(*mgmt.LoginRequest)
	changed.OperationId = uuid.NewString()
	_, err = p.login(ctx, changed)
	check("token_reuse", denied(err), err)
	changed = proto.Clone(req).(*mgmt.LoginRequest)
	changed.PeerKeys.AuthPubKey = pub
	_, err = p.login(ctx, changed)
	check("identity_change", denied(err), err)
	unchanged, err := p.login(ctx, req)
	check("reconnect_no_extension", err == nil && unchanged.Equal(deadline), err)
	extension := &mgmt.ExtendAuthSessionRequest{Meta: meta, IdentityProtocol: 1, OperationId: uuid.NewString(), JwtToken: two}
	extended, err := p.extend(ctx, extension)
	check("extension", err == nil && extended.After(deadline), err)
	recovered, err := p.extend(ctx, extension)
	check("extension_readback", err == nil && recovered.Equal(extended), err)
	extensionID := extension.OperationId
	readback, err := p.receipt(ctx, extensionID, "extend")
	check("status_extension", err == nil && readback.Equal(extended), err)
	_, err = p.receipt(ctx, original.OperationId, "register")
	check("status_superseded", denied(err), err)
	extension.OperationId = uuid.NewString()
	_, err = p.extend(ctx, extension)
	check("extension_replay", denied(err), err)
	streamCtx, stopStream := context.WithTimeout(ctx, timeout)
	defer stopStream()
	stream, initial, err := p.initialSync(streamCtx, meta)
	check("sync", err == nil && (initial.GetNetworkMap() != nil || initial.GetNetworkMapEnvelope() != nil) &&
		initial.GetSessionExpiresAt().IsValid() && initial.SessionExpiresAt.AsTime().Equal(extended), err)
	logoutCtx, stopLogout := context.WithTimeout(ctx, timeout)
	start := time.Now()
	_, err = p.client.Logout(logoutCtx, p.seal(&mgmt.Empty{}))
	stopLogout()
	check("logout", err == nil, err)
	for {
		_, err = stream.Recv()
		if err != nil {
			break
		}
	}
	check("stream_closed", denied(err), err)
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"case": "peer_management_stream_close", "milliseconds": time.Since(start).Milliseconds()})
	_, err = p.login(ctx, req)
	check("withdrawn_reconnect", denied(err), err)
	_, err = p.login(ctx, original)
	check("withdrawn_receipt", denied(err), err)
	_, err = p.receipt(ctx, extensionID, "extend")
	check("status_withdrawn", denied(err), err)
	deniedCtx, closeDenied := context.WithTimeout(ctx, timeout)
	defer closeDenied()
	_, _, err = p.initialSync(deniedCtx, meta)
	check("withdrawn_sync", denied(err), err)
}
