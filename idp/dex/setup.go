// setup.go|idp/dex/setup.go|rev 0.85.1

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
	"golang.org/x/crypto/bcrypt"
)

const ownerSetupTimeout = 10 * time.Second

// CreateFirstPostgresUser inserts the initial local user while holding a
// transaction lock that also serializes Dex's ordinary password writes. The
// main-account check runs after acquiring the lock on the identity database.
func (p *Provider) CreateFirstPostgresUser(ctx context.Context, email, username, password string, checkAccounts func(context.Context) error) (string, error) {
	record, err := newLocalPassword(email, username, password)
	if err != nil {
		return "", err
	}
	if err := createFirstPostgresPassword(ctx, p.yamlConfig, record, checkAccounts); err != nil {
		return "", err
	}
	return EncodeDexUserID(record.UserID, LocalConnectorID), nil
}

// seedPostgresHAOwner uses a configured credential only for the first owner.
// A committed identity or Management account takes precedence on every replica.
func seedPostgresHAOwner(ctx context.Context, cfg *YAMLConfig, countAccounts func(context.Context) (int64, error)) error {
	if len(cfg.StaticPasswords) != 1 {
		return errors.New("Management HA accepts one configured bootstrap owner")
	}
	owner := storage.Password(cfg.StaticPasswords[0])
	err := createFirstPostgresPassword(ctx, cfg, owner, func(ctx context.Context) error {
		count, err := countAccounts(ctx)
		if err != nil {
			return fmt.Errorf("check Management accounts before owner bootstrap: %w", err)
		}
		if count > 0 {
			return storage.ErrAlreadyExists
		}
		if _, err := bcrypt.Cost(owner.Hash); err != nil {
			return errors.New("invalid bcrypt hash for Management HA bootstrap owner")
		}
		return nil
	})
	if errors.Is(err, storage.ErrAlreadyExists) {
		return nil
	}
	return err
}

func createFirstPostgresPassword(ctx context.Context, cfg *YAMLConfig, record storage.Password, checkAccounts func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, ownerSetupTimeout)
	defer cancel()
	groups, err := json.Marshal(record.Groups)
	if err != nil {
		return fmt.Errorf("encode owner groups: %w", err)
	}
	conn, err := openSetupPostgres(ctx, cfg)
	if err != nil {
		return err
	}
	defer closeSetupPostgres(conn)
	return pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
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
}

// HasPostgresLocalUsers answers HA status from the same identity store used
// for login. It reads no password rows into the application.
func (p *Provider) HasPostgresLocalUsers(ctx context.Context) (bool, error) {
	conn, err := openSetupPostgres(ctx, p.yamlConfig)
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

func openSetupPostgres(ctx context.Context, cfg *YAMLConfig) (*pgx.Conn, error) {
	if cfg == nil || cfg.Storage.Type != "postgres" {
		return nil, errors.New("instance setup requires PostgreSQL identity storage")
	}
	dsn, _ := cfg.Storage.Config["dsn"].(string)
	setupDSN, err := setupPostgresDSN(dsn)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL identity storage configuration")
	}
	conn, err := pgx.Connect(ctx, setupDSN)
	if err != nil {
		return nil, errors.New("cannot connect to PostgreSQL identity storage for setup")
	}
	return conn, nil
}

func setupPostgresDSN(dsn string) (string, error) {
	// Match Dex SQL storage's endpoint and TLS settings. Additional DSN options,
	// such as search_path, are deliberately excluded from setup.
	pg, err := parsePostgresDSN(dsn)
	if err != nil {
		return "", err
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
	for key, path := range map[string]string{
		"sslrootcert": pg.SSL.CAFile,
		"sslcert":     pg.SSL.CertFile,
		"sslkey":      pg.SSL.KeyFile,
	} {
		if path != "" {
			params.Set(key, path)
		}
	}
	endpoint := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(pg.User, pg.Password),
		Path:     "/" + pg.Database,
		RawQuery: params.Encode(),
	}
	return endpoint.String(), nil
}

func closeSetupPostgres(conn *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = conn.Close(ctx)
}
