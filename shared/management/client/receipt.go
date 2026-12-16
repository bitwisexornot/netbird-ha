// receipt.go | shared/management/client/receipt.go | rev 2.0.0
package client

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	pb "google.golang.org/protobuf/proto"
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

	"github.com/bitwisexornot/netbranch/encryption"
	"github.com/bitwisexornot/netbranch/shared/auth/jwt"
	"github.com/bitwisexornot/netbranch/shared/management/proto"
)

const nativeProtocol = 2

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
	Operation  string `json:"operation"`
	Kind       string `json:"kind"`
	Peer       string `json:"peer"`
	Origin     string `json:"origin"`
	Account    string `json:"accountDigest"`
	Deadline   int64  `json:"expiresAt"`
	Protocol   uint32 `json:"protocol"`
	Server     string `json:"serverKey"`
	Intent     string `json:"requestDigest"`
	Generation string `json:"generationDigest"`
	Proof      string `json:"localProof"`
	dir        string
}

var errNoPendingMutation = errors.New("no pending mutation")
var errUnresolved = status.Error(codes.Aborted, "operation unresolved, reconcile the original receipt before another enrollment or extension")
var errRecovered = status.Error(codes.Aborted, "previous operation committed, reconnect without resubmitting credentials")

// Local receipt keys are domain separated from the WireGuard protocol. A MAC
// authenticates the pending request and its owner, even after a process restart.
func mutationMAC(key wgtypes.Key, domain string, body []byte) string {
	derived := hmac.New(sha256.New, key[:])
	derived.Write([]byte("netbranch/mutation-v2/" + domain))
	subkey := derived.Sum(nil)
	defer clear(subkey)
	h := hmac.New(sha256.New, subkey)
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func (p pendingMutation) proof(key wgtypes.Key) string {
	p.Proof = ""
	b, _ := json.Marshal(p)
	return mutationMAC(key, "pending", b)
}

func (p *pendingMutation) authentic(key wgtypes.Key) bool {
	return p.Protocol == nativeProtocol && len(p.Intent) == 64 && len(p.Generation) == 64 && p.Peer == key.PublicKey().String() && hmac.Equal([]byte(p.Proof), []byte(p.proof(key)))
}

// Write a complete file beside its destination and flush it before publication.
// A crash while staging a pending mutation is an ambiguous operation. Never
// overwrite the original pending directory in an attempt to recover.
func durableFile(path string, value any) error {
	buf, err := json.Marshal(value)
	if err != nil {
		return errUnresolved
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".native-intent-*")
	if err != nil {
		return errUnresolved
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(buf); err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil || publishJournalFile(name, path) != nil || syncDirectory(dir) != nil {
		return errUnresolved
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() != int64(len(buf)) {
		return errUnresolved
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, buf) {
		return errUnresolved
	}
	return nil
}

func (p *pendingMutation) path() string { return filepath.Join(p.dir, p.Operation+".json") }

// Mkdir excludes concurrent processes. The UUID in the file name prevents
// cleanup by a stale reader from unlinking a new operation for the same peer.
func (p *pendingMutation) save() error {
	if err := os.Mkdir(p.dir, 0700); err != nil {
		return err
	}
	if durableFile(p.path(), p) != nil || syncDirectory(filepath.Dir(p.dir)) != nil {
		return errUnresolved
	}
	return nil
}

type committedMutation struct {
	Pending  pendingMutation `json:"intent"`
	Deadline int64           `json:"leaseDeadline"`
	Policy   int64           `json:"policyDeadline"`
	Proof    string          `json:"localProof"`
}

func (p *pendingMutation) finish(key wgtypes.Key, deadline *timestamppb.Timestamp, policy int64) error {
	if !p.authentic(key) || !validPeerLease(deadline) || deadline.AsTime().After(time.Unix(p.Deadline, 0)) || policy != 0 && policy <= time.Now().Unix() {
		return errUnresolved
	}
	result := committedMutation{Pending: *p, Deadline: deadline.AsTime().Unix(), Policy: policy}
	b, _ := json.Marshal(result)
	result.Proof = mutationMAC(key, "committed", b)
	// Publication always precedes removal of the pending record. A crash
	// with both records present requires another authenticated status read.
	if durableFile(p.dir+".committed", result) != nil || os.Remove(p.path()) != nil || os.Remove(p.dir) != nil || syncDirectory(filepath.Dir(p.dir)) != nil {
		return errUnresolved
	}
	return nil
}

func (j journal) peerDir(peer string) string {
	return filepath.Join(j.dir, fmt.Sprintf("%x.pending", sha256.Sum256([]byte(peer))))
}

// Verify the record before accepting a clean restart. This local receipt
// never authorizes traffic. Every login still needs a fresh server decision.
func (j journal) verifyTerminal(key wgtypes.Key) error {
	peer := key.PublicKey().String()
	path := j.peerDir(peer) + ".committed"
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 || runtime.GOOS != "windows" && st.Mode().Perm()&077 != 0 {
		return errUnresolved
	}
	f, err := os.Open(path)
	if err != nil {
		return errUnresolved
	}
	defer f.Close()
	var r committedMutation
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) || jwt.DecodeConfigJSON(io.LimitReader(f, 4097), &r) != nil {
		return errUnresolved
	}
	proof := r.Proof
	r.Proof = ""
	body, err := json.Marshal(r)
	p := r.Pending
	if err != nil || !hmac.Equal([]byte(proof), []byte(mutationMAC(key, "committed", body))) ||
		!p.authentic(key) || p.Peer != peer || p.Origin != j.origin || p.Account != j.account || r.Deadline <= 0 || r.Deadline > p.Deadline {
		return errUnresolved
	}
	return nil
}

func (j journal) read(key wgtypes.Key) (*pendingMutation, error) {
	peer := key.PublicKey().String()
	dir := j.peerDir(peer)
	if j.verifyTerminal(key) != nil {
		return nil, errUnresolved
	}
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoPendingMutation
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
	if jwt.DecodeConfigJSON(io.LimitReader(f, 4097), p) != nil || !p.authentic(key) || p.Operation != id || p.Peer != peer || p.Origin != j.origin || p.Account != j.account || p.Kind != "register" && p.Kind != "extend" || p.Deadline <= time.Now().Unix() {
		return nil, errUnresolved
	}
	return p, nil
}

func (c *GrpcClient) beginMutation(ctx context.Context, kind string, server wgtypes.Key, request pb.Message) (*pendingMutation, error) {
	j, ok := ctx.Value(journalKey{}).(journal)
	if !ok || !filepath.IsAbs(j.dir) || !strings.HasPrefix(j.origin, "https://") || !j.deadline.After(time.Now()) || time.Until(j.deadline) > time.Hour {
		return nil, errUnresolved
	}
	peer := c.key.PublicKey().String()
	if j.verifyTerminal(c.key) != nil {
		return nil, errUnresolved
	}
	op := uuid.NewString()
	// Digest the exact canonical request without the bearer. Bind its
	// generation separately without storing the original token.
	var compact string
	clean := pb.Clone(request)
	switch r := clean.(type) {
	case *proto.LoginRequest:
		if kind != "register" {
			return nil, errUnresolved
		}
		compact, r.JwtToken, r.OperationId = r.JwtToken, "", op
	case *proto.ExtendAuthSessionRequest:
		if kind != "extend" {
			return nil, errUnresolved
		}
		compact, r.JwtToken, r.OperationId = r.JwtToken, "", op
	default:
		return nil, errUnresolved
	}
	body, err := pb.MarshalOptions{Deterministic: true}.Marshal(clean)
	if err != nil || compact == "" {
		return nil, errUnresolved
	}
	p := &pendingMutation{Operation: op, Protocol: nativeProtocol, Server: server.String(), Intent: fmt.Sprintf("%x", sha256.Sum256(body)), Generation: mutationMAC(c.key, "generation", []byte(compact)), Kind: kind, Peer: peer, Origin: j.origin, Account: j.account, Deadline: j.deadline.Unix(), dir: j.peerDir(peer)}
	p.Proof = p.proof(c.key)
	if err := p.save(); err != nil {
		if errors.Is(err, os.ErrExist) {
			prior, err := j.read(c.key)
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
func (c *GrpcClient) resolveReceipt(ctx context.Context, p *pendingMutation, server wgtypes.Key) (*proto.ReceiptStatusResponse, error) {
	if ctx.Err() != nil || !p.authentic(c.key) || p.Server != server.String() {
		return nil, errUnresolved
	}
	body, err := encryption.EncryptMessage(server, c.key, &proto.ReceiptStatusRequest{OperationId: p.Operation, Kind: p.Kind, IdentityProtocol: nativeProtocol})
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
	if encryption.DecryptMessage(server, c.key, msg.Body, out) != nil || !out.Committed || ctx.Err() != nil || p.finish(c.key, out.SessionExpiresAt, out.PolicyExpiresAt) != nil {
		return nil, errUnresolved
	}
	return out, nil
}

// ReconcileMutation checks for an interrupted mutation before prompting again.
// No pending record means there is nothing to recover.
func (c *GrpcClient) ReconcileMutation(ctx context.Context) error {
	j, ok := ctx.Value(journalKey{}).(journal)
	if !ok || !filepath.IsAbs(j.dir) {
		return errUnresolved
	}
	p, err := j.read(c.key)
	if errors.Is(err, errNoPendingMutation) {
		return nil
	}
	if err != nil {
		return err
	}
	server, err := c.getServerPublicKey()
	if err != nil {
		return errUnresolved
	}
	_, err = c.resolveReceipt(ctx, p, *server)
	return err
}
