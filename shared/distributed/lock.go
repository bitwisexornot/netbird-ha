// lock.go|shared/distributed/lock.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package distributed

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	minLockTTL = 300 * time.Millisecond
	maxLockTTL = time.Hour
)

var (
	ErrLeaseHeld     = errors.New("distributed lease is already held")
	ErrLeaseLost     = errors.New("distributed lease ownership lost")
	ErrFenceRejected = errors.New("distributed mutation fence rejected")
)

// Fence identifies one acquisition of a resource within a Redis namespace.
// Owner distinguishes two acquisitions even when an operator restores an old
// coordinator snapshot. Generation ordering requires the coordinator's fence
// counters to survive outages, eviction, and failover without rollbacks.
type Fence struct {
	Namespace  string
	Resource   string
	Generation int64
	Owner      string
}

// RedisLock creates renewable resource leases backed by one Redis coordinator.
// The caller owns the client and must stop or release its leases before close.
type RedisLock struct {
	client *Client
}

func NewRedisLock(client *Client) *RedisLock {
	return &RedisLock{client: client}
}

// Repeating the same request after a lost reply retains its original fence.
// Read the INCR result as a string to preserve all 64 bits through Redis Lua.
var acquireLease = redis.NewScript(`
local prefix = ARGV[1] .. ':'
local owner = redis.call('GET', KEYS[1])
if owner then
    if string.sub(owner, 1, #prefix) == prefix then
        return string.sub(owner, #prefix + 1)
    end
    return false
end
redis.call('INCR', KEYS[2])
local generation = redis.call('GET', KEYS[2])
redis.call('PSETEX', KEYS[1], ARGV[2], prefix .. generation)
return generation
`)

var renewLease = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('PEXPIRE', KEYS[1], ARGV[2])
end
return 0
`)

var releaseLease = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
`)

// Acquire makes one bounded claim. The caller's context bounds both the claim
// and the resulting lease's lifetime. Call Release with a cleanup context when
// finished. An uncertain claim is unusable and its Redis key expires by TTL.
func (l *RedisLock) Acquire(ctx context.Context, resource string, ttl time.Duration) (*Lease, error) {
	if !validComponent(resource, 1024) {
		return nil, errors.New("distributed lease resource must be nonempty UTF-8 of at most 1024 bytes without whitespace or controls")
	}
	if ttl < minLockTTL || ttl > maxLockTTL {
		return nil, fmt.Errorf("distributed lease TTL must be between %s and %s", minLockTTL, maxLockTTL)
	}
	ttl = ttl.Truncate(time.Millisecond)
	owner, err := NewToken()
	if err != nil {
		return nil, fmt.Errorf("generate distributed lease owner: %w", err)
	}

	namespace := l.client.Namespace()
	key := NamespaceKey(namespace, "lock", resource, "lease")
	sequence := NamespaceKey(namespace, "lock", resource, "fence")
	start := time.Now()
	expires := start.Add(ttl)
	claimDeadline := start.Add(min(ttl, l.client.Timeout()))
	claimCtx, cancel := context.WithDeadline(ctx, claimDeadline)
	defer cancel()
	value, err := acquireLease.Run(claimCtx, l.client, []string{key, sequence}, owner, ttl.Milliseconds()).Text()
	if errors.Is(err, redis.Nil) {
		return nil, ErrLeaseHeld
	}
	if err != nil {
		return nil, redisOperationError("acquire distributed lease", err)
	}
	if claimCtx.Err() != nil {
		return nil, fmt.Errorf("%w: %w", ErrLeaseLost, claimCtx.Err())
	}
	if !time.Now().Before(claimDeadline) {
		return nil, ErrLeaseLost
	}
	generation, err := strconv.ParseInt(value, 10, 64)
	if err != nil || generation <= 0 {
		return nil, errors.New("invalid distributed lease fence generation")
	}

	leaseCtx, lose := context.WithCancelCause(ctx)
	lease := &Lease{
		client: l.client,
		key:    key,
		value:  owner + ":" + value,
		fence:  Fence{Namespace: namespace, Resource: resource, Generation: generation, Owner: owner},
		ttl:    ttl,
		ctx:    leaseCtx,
		lose:   lose,
		done:   make(chan struct{}),
	}
	lease.expires.Store(&expires)
	go lease.heartbeat()
	return lease, nil
}

// Lease is one acquisition. Once lost, it cannot be renewed or used by Mutate.
type Lease struct {
	client  *Client
	key     string
	value   string
	fence   Fence
	ttl     time.Duration
	ctx     context.Context
	lose    context.CancelCauseFunc
	done    chan struct{}
	expires atomic.Pointer[time.Time]
}

// Context is canceled when the holding context ends or ownership is uncertain.
func (l *Lease) Context() context.Context { return l.ctx }

func (l *Lease) Fence() Fence { return l.fence }

func (l *Lease) Check() error {
	if l.ctx.Err() == nil && time.Now().Before(*l.expires.Load()) {
		return nil
	}
	l.lose(ErrLeaseLost)
	return ErrLeaseLost
}

func (l *Lease) heartbeat() {
	defer close(l.done)
	ticker := time.NewTicker(l.ttl / 3)
	defer ticker.Stop()
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-ticker.C:
			if l.Renew(l.ctx) != nil {
				return
			}
		}
	}
}

// Renew extends the Redis deadline only while the exact acquisition owns it.
// Any uncertain renewal cancels the lease and allows Redis to expire its key.
func (l *Lease) Renew(ctx context.Context) error {
	if err := l.Check(); err != nil {
		return err
	}
	start := time.Now()
	deadline := start.Add(min(l.expires.Load().Sub(start), l.client.Timeout()))
	op, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stop := context.AfterFunc(l.ctx, cancel)
	defer stop()
	confirmed, err := renewLease.Run(op, l.client, []string{l.key}, l.value, l.ttl.Milliseconds()).Int()
	if err != nil {
		l.lose(ErrLeaseLost)
		return fmt.Errorf("%w: %w", ErrLeaseLost, redisOperationError("renew distributed lease", err))
	}
	if confirmed != 1 || op.Err() != nil || l.ctx.Err() != nil || !time.Now().Before(deadline) {
		l.lose(ErrLeaseLost)
		return ErrLeaseLost
	}

	// Redis starts counting TTL after the send. The send time is a conservative
	// lower bound, independent of network latency and host clock skew.
	expires := start.Add(l.ttl)
	for current := l.expires.Load(); expires.After(*current); current = l.expires.Load() {
		if l.expires.CompareAndSwap(current, &expires) {
			break
		}
	}
	return l.Check()
}

// Release stops renewal and deletes only this acquisition. An expired or
// superseded lease is a no-op. A Redis error can be retried with a fresh cleanup
// context. The cleanup context must outlive the lease context.
func (l *Lease) Release(ctx context.Context) error {
	l.lose(ErrLeaseLost)
	op, cancel := context.WithTimeout(ctx, l.client.Timeout())
	defer cancel()
	select {
	case <-l.done:
	case <-op.Done():
		return op.Err()
	}
	if err := releaseLease.Run(op, l.client, []string{l.key}, l.value).Err(); err != nil {
		return redisOperationError("release distributed lease", err)
	}
	return nil
}

// FenceStore guards a durable resource under the application store's own
// transaction. It must record a higher generation or confirm the same generation
// and owner, reject older generations and conflicting owners with
// ErrFenceRejected, and run the mutation in that same transaction. It must keep
// the high-water mark across restarts and roll back the transaction on context
// cancellation or a mutation error. T is the transaction the store supplies.
type FenceStore[T any] interface {
	WithFence(context.Context, Fence, func(context.Context, T) error) error
}

// Mutate passes a lease's fence to the durable target and cancels the transaction
// when the lease is lost. The target-side fence is necessary for a paused or
// partitioned former holder that resumes after a replacement commits.
func Mutate[T any](ctx context.Context, lease *Lease, store FenceStore[T], change func(context.Context, T) error) error {
	if err := lease.Check(); err != nil {
		return err
	}
	mutationCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(lease.Context(), func() { cancel(ErrLeaseLost) })
	defer stop()
	return store.WithFence(mutationCtx, lease.Fence(), func(txCtx context.Context, tx T) error {
		if err := lease.Check(); err != nil {
			return err
		}
		if err := change(txCtx, tx); err != nil {
			return err
		}
		return lease.Check()
	})
}
