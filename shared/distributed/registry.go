// registry.go|shared/distributed/registry.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package distributed

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/redis/go-redis/v9"
)

const (
	redisNamespacePrefix = "netbird:ha:v1:"
	tokenBytes           = 16
	tokenSize            = tokenBytes * 2
)

var (
	// ErrInvalidOwner identifies a persisted registry record with an unexpected encoding or Redis type.
	ErrInvalidOwner = errors.New("invalid Redis peer ownership record")

	claimPeer = redis.NewScript(`
local current = redis.call("GET", KEYS[1])
if current and string.sub(ARGV[1], 1, 2) == "L:" and string.sub(current, 1, 2) ~= "L:" then
    return 0
end
redis.call("SET", KEYS[1], ARGV[1], "PX", ARGV[2])
return 1`)

	renewPeer = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("PEXPIRE", KEYS[1], ARGV[2])
end
return 0`)

	releasePeer = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("DEL", KEYS[1])
end
return 0`)
)

// NamespaceKey encodes each component injectively. The separator does not
// belong to the encoding alphabet.
func NamespaceKey(namespace string, components ...string) string {
	var key strings.Builder
	key.WriteString(redisNamespacePrefix)
	key.WriteString(base64.RawURLEncoding.EncodeToString([]byte(namespace)))
	for _, component := range components {
		key.WriteByte(':')
		key.WriteString(base64.RawURLEncoding.EncodeToString([]byte(component)))
	}
	return key.String()
}

// Owner identifies one stream registration. The Token changes on every claim,
// including a reconnect to the same instance.
type Owner struct {
	Node          string
	Token         string
	Authenticated bool
}

// NewToken produces a cryptographically random acquisition or stream token.
func NewToken() (string, error) {
	var random [tokenBytes]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", errors.New("could not generate an HA ownership token")
	}
	return hex.EncodeToString(random[:]), nil
}

func validOwnerToken(token string) bool {
	if len(token) != tokenSize {
		return false
	}
	for _, character := range token {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}

func (owner Owner) valid() bool {
	return validComponent(owner.Node, 128) && validOwnerToken(owner.Token)
}

func (owner Owner) encode() string {
	kind := "L:"
	if owner.Authenticated {
		kind = "A:"
	}
	return kind + base64.RawURLEncoding.EncodeToString([]byte(owner.Node)) + ":" + owner.Token
}

func decodeOwner(raw string) (Owner, error) {
	kind, rest, ok := strings.Cut(raw, ":")
	if !ok || (kind != "A" && kind != "L") {
		return Owner{}, ErrInvalidOwner
	}
	node, token, ok := strings.Cut(rest, ":")
	if !ok || len(node) > base64.RawURLEncoding.EncodedLen(128) {
		return Owner{}, ErrInvalidOwner
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(node)
	owner := Owner{Node: string(decoded), Token: token, Authenticated: kind == "A"}
	if err != nil || !owner.valid() || owner.encode() != raw {
		return Owner{}, ErrInvalidOwner
	}
	return owner, nil
}

// Registry stores one expiring lease for each Signal recipient in a namespace.
type Registry struct {
	client *Client
}

func NewRegistry(client *Client) *Registry {
	return &Registry{client: client}
}

// Claim registers a new owner. An unauthenticated stream cannot replace an
// authenticated owner. The admission check and its write form one transition.
func (r *Registry) Claim(ctx context.Context, peer string, owner Owner) (bool, error) {
	return r.update(ctx, "claim", claimPeer, peer, owner, r.client.LeaseTTL().Milliseconds())
}

// Renew extends the lease only while the original owner still holds it.
func (r *Registry) Renew(ctx context.Context, peer string, owner Owner) (bool, error) {
	return r.update(ctx, "renew", renewPeer, peer, owner, r.client.LeaseTTL().Milliseconds())
}

// Release deletes only the requesting stream's own registration.
func (r *Registry) Release(ctx context.Context, peer string, owner Owner) (bool, error) {
	return r.update(ctx, "release", releasePeer, peer, owner)
}

// Lookup returns a currently registered owner. An expired key is a cache miss.
func (r *Registry) Lookup(ctx context.Context, peer string) (Owner, bool, error) {
	if !validComponent(peer, 256) {
		return Owner{}, false, errors.New("invalid Signal peer key")
	}
	bounded, cancel := context.WithTimeout(ctx, r.client.Timeout())
	defer cancel()
	record, err := r.client.Get(bounded, r.key(peer)).Result()
	if errors.Is(err, redis.Nil) {
		return Owner{}, false, nil
	}
	if redis.HasErrorPrefix(err, "WRONGTYPE") {
		return Owner{}, false, ErrInvalidOwner
	}
	if err != nil {
		return Owner{}, false, redisOperationError("Redis peer lookup failed", err)
	}
	owner, err := decodeOwner(record)
	return owner, err == nil, err
}

func (r *Registry) update(ctx context.Context, action string, script *redis.Script, peer string, owner Owner, args ...any) (bool, error) {
	if !validComponent(peer, 256) || !owner.valid() || owner.Node != r.client.InstanceID() {
		return false, errors.New("invalid Signal peer or local owner")
	}
	bounded, cancel := context.WithTimeout(ctx, r.client.Timeout())
	defer cancel()
	value, err := script.Run(bounded, r.client, []string{r.key(peer)}, append([]any{owner.encode()}, args...)...).Int64()
	if err != nil {
		return false, redisOperationError("Redis peer "+action+" failed", err)
	}
	return value == 1, nil
}

func (r *Registry) key(peer string) string {
	return NamespaceKey(r.client.Namespace(), "signal", "peer", peer)
}
