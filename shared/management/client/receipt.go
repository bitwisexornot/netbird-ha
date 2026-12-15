// receipt.go | shared/management/client/receipt.go | rev 1.0.0
package client

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/shared/auth/jwt"
	"github.com/netbirdio/netbird/shared/management/proto"
)

type journalKey struct{}
type journal struct {
	dir, origin, account string
	deadline             time.Time
}

// WithMutationJournal attaches the private state directory of a locally
// verified site. No credential or subject is written to the journal.
func WithMutationJournal(ctx context.Context, dir, origin, issuer, subject string, deadline time.Time) context.Context {
	account := fmt.Sprintf("%x", sha256.Sum256([]byte(issuer+"\x00"+subject)))
	return context.WithValue(ctx, journalKey{}, journal{dir, origin, account, deadline})
}

type pendingMutation struct {
	Operation string `json:"operation"`
	Kind      string `json:"kind"`
	Peer      string `json:"peer"`
	Origin    string `json:"origin"`
	Account   string `json:"accountDigest"`
	Deadline  int64  `json:"expiresAt"`
	dir       string
}

var errUnresolved = status.Error(codes.Aborted, "operation unresolved, reconcile the original receipt before another enrollment or extension")
var errRecovered = status.Error(codes.Aborted, "previous operation committed, reconnect without resubmitting credentials")

func syncDirectory(path string) error {
	// Windows does not support FlushFileBuffers on an ordinary directory handle.
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (p *pendingMutation) path() string { return filepath.Join(p.dir, p.Operation+".json") }

// Mkdir excludes concurrent processes. The UUID in the file name prevents
// cleanup by a stale reader from unlinking a new operation for the same peer.
func (p *pendingMutation) save() error {
	if err := os.Mkdir(p.dir, 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(p.path(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errUnresolved
	}
	err = json.NewEncoder(f).Encode(p)
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil || syncDirectory(p.dir) != nil || syncDirectory(filepath.Dir(p.dir)) != nil {
		return errUnresolved
	}
	return nil
}

func (p *pendingMutation) finish(deadline *timestamppb.Timestamp) error {
	if !validPeerLease(deadline) || deadline.AsTime().After(time.Unix(p.Deadline, 0)) ||
		os.Remove(p.path()) != nil || os.Remove(p.dir) != nil || syncDirectory(filepath.Dir(p.dir)) != nil {
		return errUnresolved
	}
	return nil
}

func (j journal) peerDir(peer string) string {
	return filepath.Join(j.dir, fmt.Sprintf("%x.pending", sha256.Sum256([]byte(peer))))
}

func (j journal) read(peer string) (*pendingMutation, error) {
	dir := j.peerDir(peer)
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !st.IsDir() || runtime.GOOS != "windows" && st.Mode().Perm()&077 != 0 {
		return nil, errUnresolved
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || !files[0].Type().IsRegular() {
		return nil, errUnresolved
	}
	id := strings.TrimSuffix(files[0].Name(), ".json")
	parsed, err := uuid.Parse(id)
	if err != nil || parsed == uuid.Nil || parsed.String() != id || id+".json" != files[0].Name() {
		return nil, errUnresolved
	}
	f, err := os.Open(filepath.Join(dir, files[0].Name()))
	if err != nil {
		return nil, errUnresolved
	}
	defer f.Close()
	p := &pendingMutation{dir: dir}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > 4096 || runtime.GOOS != "windows" && st.Mode().Perm()&077 != 0 {
		return nil, errUnresolved
	}
	if jwt.DecodeConfigJSON(io.LimitReader(f, 4097), p) != nil || p.Operation != id || p.Peer != peer || p.Origin != j.origin || p.Account != j.account || p.Kind != "register" && p.Kind != "extend" || p.Deadline <= time.Now().Unix() {
		return nil, errUnresolved
	}
	return p, nil
}

func (c *GrpcClient) beginMutation(ctx context.Context, kind string, server wgtypes.Key) (*pendingMutation, error) {
	j, ok := ctx.Value(journalKey{}).(journal)
	if !ok || !filepath.IsAbs(j.dir) || !strings.HasPrefix(j.origin, "https://") || !j.deadline.After(time.Now()) || time.Until(j.deadline) > time.Hour {
		return nil, errUnresolved
	}
	peer := c.key.PublicKey().String()
	p := &pendingMutation{Operation: uuid.NewString(), Kind: kind, Peer: peer, Origin: j.origin, Account: j.account, Deadline: j.deadline.Unix(), dir: j.peerDir(peer)}
	if err := p.save(); err != nil {
		if errors.Is(err, os.ErrExist) {
			prior, err := j.read(peer)
			if err == nil && prior != nil {
				if _, err = c.resolveReceipt(ctx, prior, server); err == nil {
					return nil, errRecovered
				}
			}
		}
		return nil, errUnresolved
	}
	return p, nil
}

// Read only. The Management endpoint verifies possession of the same peer
// key, kind and operation UUID. No second mutation is sent after a timeout.
func (c *GrpcClient) resolveReceipt(ctx context.Context, p *pendingMutation, server wgtypes.Key) (*timestamppb.Timestamp, error) {
	if ctx.Err() != nil {
		return nil, errUnresolved
	}
	body, err := encryption.EncryptMessage(server, c.key, &proto.ReceiptStatusRequest{OperationId: p.Operation, Kind: p.Kind, IdentityProtocol: 1})
	if err != nil {
		return nil, errUnresolved
	}
	bounded, cancel := context.WithTimeout(ctx, ConnectTimeout)
	defer cancel()
	msg, err := c.realClient.ReceiptStatus(bounded, &proto.EncryptedMessage{WgPubKey: c.key.PublicKey().String(), Body: body})
	if err != nil || msg == nil || msg.GetWgPubKey() != server.String() {
		return nil, errUnresolved
	}
	out := &proto.ReceiptStatusResponse{}
	if encryption.DecryptMessage(server, c.key, msg.Body, out) != nil || !out.Committed || ctx.Err() != nil || p.finish(out.SessionExpiresAt) != nil {
		return nil, errUnresolved
	}
	return out.SessionExpiresAt, nil
}

// ReconcileMutation checks for an interrupted mutation before prompting again.
// No pending record means there is nothing to recover.
func (c *GrpcClient) ReconcileMutation(ctx context.Context) error {
	j, ok := ctx.Value(journalKey{}).(journal)
	if !ok || !filepath.IsAbs(j.dir) {
		return errUnresolved
	}
	p, err := j.read(c.key.PublicKey().String())
	if err != nil || p == nil {
		return err
	}
	server, err := c.getServerPublicKey()
	if err != nil {
		return errUnresolved
	}
	_, err = c.resolveReceipt(ctx, p, *server)
	return err
}
