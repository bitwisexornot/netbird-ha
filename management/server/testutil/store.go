// management/server/testutil/store.go | rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package testutil

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/redis/go-redis/v9"
)

const fixtureFile = "/run/netbird-ha-test/fixtures.json"

// FixtureConfig describes services provisioned in the test guest.
type FixtureConfig struct {
	Required       bool   `json:"required"`
	PostgresDSN    string `json:"postgres_dsn"`
	LegacyMySQLDSN string `json:"mysql_dsn"` // Accepted for Stage 01 fixture file compatibility.
	RedisURL       string `json:"redis_url"`
	S3Endpoint     string `json:"s3_endpoint"`
	S3AccessKey    string `json:"s3_access_key"`
	S3SecretKey    string `json:"s3_secret_key"`
}

// LoadFixtures reads guest-owned fixture settings. A missing file indicates
// that the caller is outside a configured fixture test run.
func LoadFixtures() (FixtureConfig, error) {
	var cfg FixtureConfig
	info, err := os.Lstat(fixtureFile)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("inspect native fixture file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 64<<10 {
		return cfg, fmt.Errorf("native fixture file %s must be a private regular file up to 64 KiB", fixtureFile)
	}

	f, err := os.Open(fixtureFile)
	if err != nil {
		return cfg, fmt.Errorf("open native fixture file: %w", err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0077 != 0 || opened.Size() > 64<<10 {
		return cfg, errors.New("native fixture file changed during open")
	}
	decoder := json.NewDecoder(io.LimitReader(f, 64<<10+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return cfg, errors.New("invalid native fixture settings")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return cfg, errors.New("native fixture settings contain extra data")
	}
	return cfg, nil
}

// Fixtures loads the guest fixture file for a test or benchmark.
func Fixtures(t testing.TB) FixtureConfig {
	t.Helper()
	cfg, err := LoadFixtures()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// RequireFixture fails a configured fixture run when a requested service is missing.
// Ordinary test runs without the corresponding native service skip that test.
func (cfg FixtureConfig) RequireFixture(t testing.TB, name, setting string) {
	t.Helper()
	if setting != "" {
		return
	}
	if cfg.Required {
		t.Fatalf("required %s fixture is missing in %s", name, fixtureFile)
	}
	t.Skipf("%s fixture is not configured in %s", name, fixtureFile)
}

// RequirePostgresFixture guards tests using the store package's PostgreSQL path.
// Existing test DSN overrides are accepted by that path.
func RequirePostgresFixture(t testing.TB) {
	t.Helper()
	dsn, ok := os.LookupEnv("NB_STORE_ENGINE_POSTGRES_DSN")
	if !ok {
		dsn = os.Getenv("NETBIRD_STORE_ENGINE_POSTGRES_DSN")
	}
	if dsn != "" {
		return
	}
	cfg := Fixtures(t)
	if os.Getenv("NETBIRD_STORE_ENGINE") == "postgres" {
		cfg.Required = true
	}
	cfg.RequireFixture(t, "PostgreSQL", cfg.PostgresDSN)
}

// RedisFixture verifies the guest Redis service and returns its configured URL.
// Tests sharing the service must namespace their keys.
func RedisFixture(t testing.TB) string {
	t.Helper()
	cfg := Fixtures(t)
	cfg.RequireFixture(t, "Redis", cfg.RedisURL)
	options, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		t.Fatal("invalid Redis fixture URL")
	}
	options.DialTimeout = 2 * time.Second
	options.ReadTimeout = 2 * time.Second
	options.WriteTimeout = 2 * time.Second
	options.MaxRetries = -1
	options.ContextTimeoutEnabled = true
	client := redis.NewClient(options)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatal("Redis fixture did not answer PING")
	}
	return cfg.RedisURL
}

// PostgresTestDatabase creates a fresh database in the guest PostgreSQL service.
// It only accepts a DSN from the fixture file to keep administrative operations
// on the disposable guest instance.
func PostgresTestDatabase(t testing.TB) string {
	t.Helper()
	cfg := Fixtures(t)
	if os.Getenv("NETBIRD_STORE_ENGINE") == "postgres" {
		cfg.Required = true
	}
	cfg.RequireFixture(t, "PostgreSQL", cfg.PostgresDSN)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dsn, cleanup, err := NewPostgresFixtureDatabase(ctx, cfg.PostgresDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := cleanup(); err != nil {
			t.Error(err)
		}
	})
	return dsn
}

// NewPostgresFixtureDatabase opens a disposable database on a guest fixture.
// The caller must close its database connections before invoking cleanup.
func NewPostgresFixtureDatabase(ctx context.Context, fixtureDSN string) (string, func() error, error) {
	dsn, err := url.Parse(fixtureDSN)
	if err != nil || dsn.Host == "" || (dsn.Scheme != "postgres" && dsn.Scheme != "postgresql") {
		return "", nil, errors.New("invalid PostgreSQL fixture URL")
	}

	admin, err := sql.Open("pgx", fixtureDSN)
	if err != nil {
		return "", nil, errors.New("could not open native PostgreSQL fixture")
	}

	name := "nb_fixture_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		_ = admin.Close()
		return "", nil, errors.New("could not create a disposable PostgreSQL fixture database")
	}

	cleanup := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, dropErr := admin.ExecContext(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		closeErr := admin.Close()
		if dropErr != nil {
			dropErr = fmt.Errorf("could not drop disposable PostgreSQL fixture database %s", name)
		}
		return errors.Join(dropErr, closeErr)
	}
	dsn.Path = "/" + name
	return dsn.String(), cleanup, nil
}
