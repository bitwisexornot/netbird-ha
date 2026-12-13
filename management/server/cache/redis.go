package cache

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/eko/gocache/lib/v4/store"
	redisstore "github.com/eko/gocache/store/redis/v4"
	"github.com/redis/go-redis/v9"
	log "github.com/sirupsen/logrus"
)

type redisStore struct {
	store.StoreInterface
	client    *redis.Client
	namespace string
}

var compareAndSwapScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
return 1
`)

var compareAndDeleteScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
return redis.call('DEL', KEYS[1])
`)

func getRedisStore(ctx context.Context, redisEnvAddr string, maxConn int) (Store, error) {
	options, err := redis.ParseURL(redisEnvAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid Redis cache URL")
	}

	options.MaxIdleConns = int(math.Ceil(float64(maxConn) * 0.5)) // 50% of max conns
	options.MinIdleConns = int(math.Ceil(float64(maxConn) * 0.1)) // 10% of max conns
	options.MaxActiveConns = maxConn
	options.ConnMaxIdleTime = 30 * time.Minute
	options.ConnMaxLifetime = 0
	options.PoolTimeout = 10 * time.Second
	options.ContextTimeoutEnabled = true
	// A consuming command may have executed even if Redis did not return its reply.
	// Leave retry decisions to the caller and do not reinterpret the outcome as a miss.
	options.MaxRetries = -1
	redisClient := redis.NewClient(options)
	subCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	_, err = redisClient.Ping(subCtx).Result()
	if err != nil {
		_ = redisClient.Close()
		return nil, err
	}

	log.WithContext(subCtx).Infof("using redis cache at %s", options.Addr)

	return NewRedisStore(redisClient, ""), nil
}

// NewRedisStore wraps an existing pool. The caller owns the pool and closes it
// after store consumers shut down. A namespace isolates regular and atomic keys.
func NewRedisStore(client *redis.Client, namespacePrefix string) Store {
	var delegate redisstore.RedisClientInterface = client
	if namespacePrefix != "" {
		delegate = &redisNamespaceClient{client: client, prefix: namespacePrefix}
	}
	return &redisStore{
		StoreInterface: redisstore.NewRedis(delegate),
		client:         client,
		namespace:      namespacePrefix,
	}
}

func (s *redisStore) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	return s.client.SetNX(ctx, s.namespace+key, value, ttl).Result()
}

func (s *redisStore) GetDel(ctx context.Context, key string) (string, bool, error) {
	value, err := s.client.GetDel(ctx, s.namespace+key).Result()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func (s *redisStore) CompareAndSwap(ctx context.Context, key, previous, value string, ttl time.Duration) (bool, error) {
	swapped, err := compareAndSwapScript.Run(ctx, s.client, []string{s.namespace + key}, previous, value, max(ttl.Milliseconds(), 1)).Int()
	return swapped == 1, err
}

func (s *redisStore) CompareAndDelete(ctx context.Context, key, previous string) (bool, error) {
	deleted, err := compareAndDeleteScript.Run(ctx, s.client, []string{s.namespace + key}, previous).Int()
	return deleted == 1, err
}

// redisNamespaceClient scopes the gocache delegate's value and tag keys. Tag
// members stay unprefixed because the delegate passes them back to Delete.
type redisNamespaceClient struct {
	client *redis.Client
	prefix string
}

func (c *redisNamespaceClient) Get(ctx context.Context, key string) *redis.StringCmd {
	return c.client.Get(ctx, c.prefix+key)
}

func (c *redisNamespaceClient) TTL(ctx context.Context, key string) *redis.DurationCmd {
	return c.client.TTL(ctx, c.prefix+key)
}

func (c *redisNamespaceClient) Expire(ctx context.Context, key string, ttl time.Duration) *redis.BoolCmd {
	return c.client.Expire(ctx, c.prefix+key, ttl)
}

func (c *redisNamespaceClient) Set(ctx context.Context, key string, value any, ttl time.Duration) *redis.StatusCmd {
	return c.client.Set(ctx, c.prefix+key, value, ttl)
}

func (c *redisNamespaceClient) Del(ctx context.Context, keys ...string) *redis.IntCmd {
	namespaced := make([]string, len(keys))
	for i, key := range keys {
		namespaced[i] = c.prefix + key
	}
	return c.client.Del(ctx, namespaced...)
}

func (c *redisNamespaceClient) SAdd(ctx context.Context, key string, members ...any) *redis.IntCmd {
	return c.client.SAdd(ctx, c.prefix+key, members...)
}

func (c *redisNamespaceClient) SMembers(ctx context.Context, key string) *redis.StringSliceCmd {
	return c.client.SMembers(ctx, c.prefix+key)
}

func (c *redisNamespaceClient) FlushAll(ctx context.Context) *redis.StatusCmd {
	cmd := redis.NewStatusCmd(ctx)
	cmd.SetErr(errors.New("cannot flush a namespaced cache"))
	return cmd
}
