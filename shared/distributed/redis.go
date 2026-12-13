// redis.go|shared/distributed/redis.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package distributed

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"
)

// Client owns the authenticated Redis connection pool and this node's HA
// identity. Close it after its subsystems have stopped.
type Client struct {
	*redis.Client
	config     Config
	signingKey []byte
}

// NewClient validates the effective configuration and opens a Redis pool after
// a bounded, authenticated probe. A failed probe closes the pool immediately.
func NewClient(ctx context.Context, cfg Config) (*Client, error) {
	cfg = cfg.withDefaults()
	settings, err := cfg.connectionSettings()
	if err != nil {
		return nil, err
	}
	if cfg.InstanceID == "" {
		cfg.InstanceID, err = NewToken()
		if err != nil {
			return nil, err
		}
	}
	client := redis.NewClient(&redis.Options{
		Addr:                  cfg.RedisAddress,
		Username:              cfg.RedisUsername,
		Password:              settings.password,
		TLSConfig:             settings.tls,
		DialTimeout:           cfg.Timeout,
		DialerRetries:         1,
		ReadTimeout:           cfg.Timeout,
		WriteTimeout:          cfg.Timeout,
		PoolTimeout:           cfg.Timeout,
		PoolSize:              16,
		MaxActiveConns:        32,
		MaxConcurrentDials:    4,
		ContextTimeoutEnabled: true,
		DisableIdentity:       true,
		MaintNotificationsConfig: &maintnotifications.Config{
			Mode: maintnotifications.ModeDisabled,
		},
		// The result of a lost reply to a state-changing command can be
		// ambiguous. Never let the driver replay a peer takeover or lock claim.
		MaxRetries: -1,
	})
	probe, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	if err := client.Ping(probe).Err(); err != nil {
		_ = client.Close()
		return nil, redisOperationError("Redis readiness probe failed", err)
	}
	return &Client{Client: client, config: cfg, signingKey: settings.signingKey}, nil
}

func (c *Client) Namespace() string       { return c.config.Namespace }
func (c *Client) InstanceID() string      { return c.config.InstanceID }
func (c *Client) LeaseTTL() time.Duration { return c.config.LeaseTTL }
func (c *Client) Timeout() time.Duration  { return c.config.Timeout }

// SigningKey returns a copy of the validated Signal envelope key.
func (c *Client) SigningKey() []byte {
	return append([]byte(nil), c.signingKey...)
}

// redisOperationError keeps Redis diagnostics and command arguments out of
// application errors and preserves explicit cancellation or deadline state.
func redisOperationError(label string, err error) error {
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: %w", label, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", label, context.DeadlineExceeded)
	}
	return errors.New(label)
}
