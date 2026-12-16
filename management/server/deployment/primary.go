// primary.go|management/server/deployment/primary.go|rev 4.1.0

package deployment

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Primary requires an explicit local socket or a verified remote TLS server.
// Reject implicit downgrade candidates in multi-host DSNs.
func Primary(ctx context.Context, path string) (*pgx.Conn, error) {
	b, err := ReadSecret(path)
	if err != nil {
		return nil, err
	}
	cfg, err := pgx.ParseConfig(strings.TrimSpace(string(b)))
	if err != nil || cfg.Database == "" || cfg.User == "" || len(cfg.Fallbacks) > 0 || !strings.HasPrefix(cfg.Host, "/") && (cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName == "") {
		return nil, ErrInvalid
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("primary unavailable")
	}
	var ready bool
	if c.QueryRow(ctx, `SELECT NOT pg_is_in_recovery() AND current_setting('fsync')='on'
 AND current_setting('synchronous_commit') IN ('on','remote_apply')`).Scan(&ready) != nil || !ready {
		c.Close(ctx)
		return nil, ErrInvalid
	}
	return c, nil
}
