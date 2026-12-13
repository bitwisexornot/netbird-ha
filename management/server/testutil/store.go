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

	mysql "github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/redis/go-redis/v9"
)

const fixtureFile = "/run/netbird-ha-test/fixtures.json"

// FixtureConfig describes services provisioned in the test guest.
type FixtureConfig struct {
	Required    bool   `json:"required"`
	PostgresDSN string `json:"postgres_dsn"`
	MySQLDSN    string `json:"mysql_dsn"`
	RedisURL    string `json:"redis_url"`
	S3Endpoint  string `json:"s3_endpoint"`
	S3AccessKey string `json:"s3_access_key"`
	S3SecretKey string `json:"s3_secret_key"`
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

// RequireSQLFixture guards tests that select an external SQL backend explicitly.
// Existing test DSN overrides continue to take precedence when present.
func RequireSQLFixture(t testing.TB, backend string) {
	t.Helper()
	switch backend {
	case "postgres":
		if os.Getenv("NB_STORE_ENGINE_POSTGRES_DSN") != "" || os.Getenv("NETBIRD_STORE_ENGINE_POSTGRES_DSN") != "" {
			return
		}
		cfg := Fixtures(t)
		cfg.RequireFixture(t, "PostgreSQL", cfg.PostgresDSN)
	case "mysql":
		if os.Getenv("NB_STORE_ENGINE_MYSQL_DSN") != "" || os.Getenv("NETBIRD_STORE_ENGINE_MYSQL_DSN") != "" {
			return
		}
		cfg := Fixtures(t)
		cfg.RequireFixture(t, "MySQL", cfg.MySQLDSN)
	}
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
func PostgresTestDatabase(t testing.TB) string {
	t.Helper()
	cfg := Fixtures(t)
	cfg.RequireFixture(t, "PostgreSQL", cfg.PostgresDSN)
	dsn, err := url.Parse(cfg.PostgresDSN)
	if err != nil || dsn.Host == "" || (dsn.Scheme != "postgres" && dsn.Scheme != "postgresql") {
		t.Fatal("invalid PostgreSQL fixture URL")
	}
	name := createTestDatabase(t, "pgx", cfg.PostgresDSN, " WITH (FORCE)")
	dsn.Path = "/" + name
	return dsn.String()
}

// MySQLTestDatabase creates a fresh database in the guest MySQL-compatible service.
func MySQLTestDatabase(t testing.TB) string {
	t.Helper()
	cfg := Fixtures(t)
	cfg.RequireFixture(t, "MySQL", cfg.MySQLDSN)
	dsn, err := mysql.ParseDSN(cfg.MySQLDSN)
	if err != nil {
		t.Fatal("invalid MySQL fixture DSN")
	}
	dsn.ParseTime = true
	dsn.Timeout = 5 * time.Second
	dsn.ReadTimeout = 5 * time.Second
	dsn.WriteTimeout = 5 * time.Second
	name := createTestDatabase(t, "mysql", dsn.FormatDSN(), "")
	dsn.DBName = name
	return dsn.FormatDSN()
}

func createTestDatabase(t testing.TB, driver, dsn, dropSuffix string) string {
	t.Helper()
	admin, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal("could not open native SQL fixture")
	}
	t.Cleanup(func() {
		if err := admin.Close(); err != nil {
			t.Error("could not close native SQL fixture")
		}
	})

	name := "nb_fixture_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("could not create disposable %s fixture database", driver)
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP DATABASE "+name+dropSuffix); err != nil {
			t.Errorf("could not drop disposable %s fixture database %s", driver, name)
		}
	})
	return name
}
