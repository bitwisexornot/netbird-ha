// endpoint.go|shared/management/client/endpoint.go|rev 4.2.0
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/encryption"
	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/google/uuid"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	pb "google.golang.org/protobuf/proto"
)

type requireInstallation struct{}
type installationCallbacks struct{}
type installationLifecycle struct {
	confirmed   func()
	interrupted func(error)
}

// WithInstallationConfirmed requests the direct encrypted protocol and
// notifies the engine only after Management accepts an installation receipt.
// An interrupted receipt closes the applied gate before a new stream may
// attempt to install a current, independently authorized map.
func WithInstallationConfirmed(ctx context.Context, confirmed func(), interrupted func(error)) context.Context {
	return context.WithValue(WithInstallation(ctx), installationCallbacks{}, installationLifecycle{confirmed, interrupted})
}

func installationInterrupted(ctx context.Context, err error) {
	if callbacks, ok := ctx.Value(installationCallbacks{}).(installationLifecycle); ok && callbacks.interrupted != nil {
		callbacks.interrupted(err)
	}
}

// InstallationRetryable describes only transport and current-state races.
// It authorizes no local map, receipt, or extension of a signed deadline.
func InstallationRetryable(err error) bool {
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded, codes.Aborted, codes.Canceled:
		return true
	default:
		return false
	}
}

// WithInstallation enables an encrypted receipt after each successful map
// handler return. The caller must run the fail-closed managed policy engine.
func WithInstallation(ctx context.Context) context.Context {
	return context.WithValue(ctx, requireInstallation{}, true)
}

func endpointHello(local string) (*rpc.EndpointHello, error) {
	if runtime.GOOS != "linux" {
		return nil, endpoint.ErrPolicy
	}
	b, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id, err := uuid.Parse(strings.TrimSpace(string(b)))
	if e != nil || err != nil || id == uuid.Nil {
		return nil, endpoint.ErrPolicy
	}
	boot := sha256.Sum256([]byte("netbranch/boot/v1\x00" + local + "\x00" + id.String()))
	hello := &rpc.EndpointHello{Version: endpoint.Version, Connection: make([]byte, 32), Boot: boot[:]}
	if _, e = rand.Read(hello.Connection); e != nil {
		return nil, endpoint.ErrPolicy
	}
	return hello, nil
}

func acceptFrame(hello *rpc.EndpointHello, previous, f *rpc.EndpointFrame, key string) bool {
	if hello == nil {
		return f == nil
	}
	if !endpoint.Hello(hello) || f == nil || !pb.Equal(f.Hello, hello) || f.Recipient != key || f.Deadline <= time.Now().Unix() ||
		f.Deadline > time.Now().Unix()+15 || !endpoint.ValidDigest(f.MapDigest) || !endpoint.ValidDigest(f.Challenge) ||
		f.Epoch == 0 || f.Cursor == 0 || f.Sequence == 0 || len(f.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	if previous == nil {
		return f.Sequence == 1
	}
	return f.Sequence == previous.Sequence+1 && f.Epoch >= previous.Epoch && f.Cursor >= previous.Cursor && f.Serial >= previous.Serial &&
		!bytes.Equal(previous.Challenge, f.Challenge) && (f.Serial != previous.Serial || bytes.Equal(f.MapDigest, previous.MapDigest))
}

func (c *GrpcClient) confirm(ctx context.Context, server wgtypes.Key, f *rpc.EndpointFrame) error {
	if f == nil {
		return nil
	}
	msg := &rpc.SyncMetaRequest{Applied: &rpc.EndpointReceipt{Challenge: f.Challenge, FrameDigest: endpoint.Digest(f), InstalledMap: f.MapDigest}}
	body, e := encryption.EncryptMessage(server, c.key, msg)
	if e != nil {
		return endpoint.ErrPolicy
	}
	if time.Now().Unix() >= f.Deadline {
		return status.Error(codes.DeadlineExceeded, "endpoint receipt deadline elapsed")
	}
	deadline := time.Unix(f.Deadline, 0)
	if limit := time.Now().Add(2 * time.Second); limit.Before(deadline) {
		deadline = limit
	}
	query, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if _, e = c.realClient.SyncMeta(query, &rpc.EncryptedMessage{WgPubKey: c.key.PublicKey().String(), Body: body}); e != nil {
		// Preserve only the status code. Do not disclose untrusted remote
		// error text, peer metadata, or receipt content in client logs.
		if InstallationRetryable(e) {
			return status.Error(status.Code(e), "endpoint receipt temporarily unconfirmed")
		}
		switch status.Code(e) {
		case codes.PermissionDenied, codes.Unauthenticated:
			return status.Error(codes.PermissionDenied, "endpoint receipt refused")
		default:
			return endpoint.ErrPolicy
		}
	}
	// The RPC may incorrectly report success after its own shorter budget
	// has elapsed (for example a transport completing during cancellation).
	// The child's actual deadline includes any earlier caller limit. Use
	// its monotonic comparison even if cancellation delivery is delayed.
	if err := query.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if cutoff, ok := query.Deadline(); !ok || !time.Now().Before(cutoff) {
		return status.Error(codes.DeadlineExceeded, "endpoint receipt deadline elapsed")
	}
	if time.Now().Unix() >= f.Deadline {
		return status.Error(codes.DeadlineExceeded, "endpoint receipt deadline elapsed")
	}
	if callbacks, ok := ctx.Value(installationCallbacks{}).(installationLifecycle); ok && callbacks.confirmed != nil {
		callbacks.confirmed()
	}
	return nil
}
