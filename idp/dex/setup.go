// setup.go|idp/dex/setup.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package dex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/netbirdio/dex/storage"
)

const ownerSetupTimeout = 10 * time.Second

// CreateFirstPostgresUser inserts the initial local user while holding a
// transaction lock that also serializes Dex's ordinary password writes. The
// main-account check runs after acquiring the lock on the identity database.
func (p *Provider) CreateFirstPostgresUser(ctx context.Context, email, username, password string, checkAccounts func(context.Context) error) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, ownerSetupTimeout)
	defer cancel()
	record, err := newLocalPassword(email, username, password)
	if err != nil {
		return "", err
	}
	groups, err := json.Marshal(record.Groups)
	if err != nil {
		return "", fmt.Errorf("encode owner groups: %w", err)
	}
	conn, err := p.openSetupPostgres(ctx)
	if err != nil {
		return "", err
	}
	defer closeSetupPostgres(conn)
	err = pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "LOCK TABLE password IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return fmt.Errorf("lock embedded identity setup: %w", err)
		}
		hasUsers, err := postgresHasLocalUsers(ctx, tx)
		if err != nil {
			return err
		}
		if hasUsers {
			return storage.ErrAlreadyExists
		}
		if err := checkAccounts(ctx); err != nil {
			return err
		}

		// Matches the pinned Dex storage/sql CreatePassword record. Dex does
		// not expose a transaction scoped password writer, so keep this
		// setup-only insert on the same transaction as the empty-table check.
		_, err = tx.Exec(ctx, `INSERT INTO password
			(email, hash, username, preferred_username, user_id, groups, name, email_verified)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			strings.ToLower(record.Email), record.Hash, record.Username, record.PreferredUsername,
			record.UserID, groups, record.Name, record.EmailVerified)
		if err != nil {
			return fmt.Errorf("store initial embedded identity: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return EncodeDexUserID(record.UserID, LocalConnectorID), nil
}

// HasPostgresLocalUsers answers HA status from the same identity store used
// for login. It reads no password rows into the application.
func (p *Provider) HasPostgresLocalUsers(ctx context.Context) (bool, error) {
	conn, err := p.openSetupPostgres(ctx)
	if err != nil {
		return false, err
	}
	defer closeSetupPostgres(conn)
	return postgresHasLocalUsers(ctx, conn)
}

func postgresHasLocalUsers(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (bool, error) {
	var hasUsers bool
	if err := db.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM password)").Scan(&hasUsers); err != nil {
		return false, fmt.Errorf("check embedded identity users: %w", err)
	}
	return hasUsers, nil
}

func (p *Provider) openSetupPostgres(ctx context.Context) (*pgx.Conn, error) {
	if p.yamlConfig == nil || p.yamlConfig.Storage.Type != "postgres" {
		return nil, errors.New("instance setup requires PostgreSQL identity storage")
	}
	dsn, _ := p.yamlConfig.Storage.Config["dsn"].(string)
	// Use the same parsed endpoint and TLS defaults as Dex's normal SQL
	// storage. In particular, do not honor a different DSN search_path.
	pg, err := parsePostgresDSN(dsn)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL identity storage configuration")
	}
	sslMode := pg.SSL.Mode
	if sslMode == "" {
		sslMode = "verify-full"
	}
	params := url.Values{
		"host":    {pg.Host},
		"port":    {strconv.Itoa(int(pg.Port))},
		"sslmode": {sslMode},
	}
	endpoint := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(pg.User, pg.Password),
		Path:     "/" + pg.Database,
		RawQuery: params.Encode(),
	}
	conn, err := pgx.Connect(ctx, endpoint.String())
	if err != nil {
		return nil, errors.New("cannot connect to PostgreSQL identity storage for setup")
	}
	return conn, nil
}

func closeSetupPostgres(conn *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = conn.Close(ctx)
}
