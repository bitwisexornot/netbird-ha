// main.go|management/tools/principal-migrate/main.go|rev 4.0.0

//go:build linux

// Command principal-migrate is the offline PostgreSQL identity migration owner.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/server/authority"
	d "github.com/netbirdio/netbird/management/server/deployment"
	"github.com/netbirdio/netbird/management/server/store"
)

const migrationLock int64 = 0x4e424d474d544841 // Same election as Management HA bootstrap.

type principal struct {
	Account string `json:"accountID"`
	User    string `json:"userID"`
	Subject string `json:"subject"`
}
type binding struct {
	principal
	Role      string `json:"role"`
	OldIssuer string `json:"oldIssuer"`
}
type mapping struct {
	Account string `json:"accountID"`
	Label   string `json:"label"`
	Group   string `json:"groupID"`
}
type retired struct {
	Account   string `json:"accountID"`
	OldIssuer string `json:"oldIssuer"`
	User      string `json:"userID"`
}
type configuration struct {
	Version      int         `json:"version"`
	DSNFile      string      `json:"dsnFile"`
	Operation    string      `json:"operationID"`
	Tenant       string      `json:"tenant"`
	Issuer       string      `json:"issuer"`
	NewSite      *principal  `json:"newSite,omitempty"`
	InitialUsers []principal `json:"initialUsers,omitempty"`
	ICMPMembers  []string    `json:"icmpMembers,omitempty"`
	Bindings     []binding   `json:"bindings"`
	Groups       []mapping   `json:"groups"`
	Deleted      []retired   `json:"deleted,omitempty"`
}

var errDenied = errors.New("review or approval required")

func readProtected(path string, sizeLimit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errDenied
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != 0 ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Size() > sizeLimit {
		return nil, errDenied
	}
	raw, err := io.ReadAll(io.LimitReader(f, sizeLimit+1))
	if err != nil || int64(len(raw)) > sizeLimit {
		return nil, errDenied
	}
	return raw, nil
}

// Never log raw pgx, GORM or JSON parser diagnostics; these may include
// credentials or identifiers. The protected dry run lists review blockers.
func main() {
	path := flag.String("config", "", "absolute path to root-owned mode 0600 JSON")
	action := flag.String("action", "plan", "plan or apply")
	approval := flag.String("approval", "", "SHA-256 from the signed-off dry run")
	trust := flag.String("trust", "", "independent reviewer public keys")
	reviewPath := flag.String("review", "", "protected principal review for apply")
	flag.Parse()
	os.Clearenv()
	log.SetOutput(io.Discard)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	err := run(ctx, *path, *action, *approval, *trust, *reviewPath)
	cancel()
	if err != nil {
		var pgErr *pgconn.PgError
		switch {
		case errors.As(err, &pgErr):
			fmt.Fprintf(os.Stderr, "migration failed (SQLSTATE %s)\n", pgErr.Code)
		case errors.Is(err, errDenied):
			fmt.Fprintln(os.Stderr, "migration refused; check protected input, review blockers and approval")
		default:
			fmt.Fprintln(os.Stderr, "migration unavailable; check input, database connectivity, schema and lock ownership")
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, path, action, approval, trust, reviewPath string) error {
	if os.Geteuid() != 0 || flag.NArg() != 0 || (action != "plan" && action != "apply") ||
		(action == "apply") != (len(approval) == 64) || action == "plan" && approval != "" {
		return errDenied
	}
	raw, err := readProtected(path, 16<<20)
	if err != nil {
		return err
	}
	if !utf8.Valid(raw) || !uniqueMembers(json.NewDecoder(bytes.NewReader(raw)), 0) {
		return errDenied
	}
	var cfg configuration
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil || dec.Decode(new(any)) != io.EOF {
		return errDenied
	}
	secret, err := readProtected(cfg.DSNFile, 64<<10)
	if err != nil {
		return err
	}
	dsn := strings.TrimSpace(string(secret))
	pg, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || pg.Database == "" || pg.User == "" || len(pg.Fallbacks) != 0 ||
		(!strings.HasPrefix(pg.Host, "/") && (pg.TLSConfig == nil || pg.TLSConfig.InsecureSkipVerify || pg.TLSConfig.ServerName == "")) {
		return errDenied
	}
	leader, err := pgx.ConnectConfig(ctx, pg)
	if err != nil {
		return err
	}
	defer leader.Close(context.Background())
	if _, err := leader.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLock); err != nil {
		return err
	}

	// No migrations, seed writes or DDL on a dry run. Before any fresh-site
	// schema creation, check the supplied digest against the empty inventory.
	management, err := store.NewPostgresqlStore(ctx, dsn, nil, true)
	if err != nil {
		return err
	}
	defer management.Close(ctx)
	db := management.GetDB()
	var report review
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		r, err := cfg.inspect(ctx, tx, approval, false)
		report = r
		return err
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	if action == "plan" || report.Applied {
		if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
			return err
		}
		if len(report.Blockers) > 0 {
			return errDenied
		}
		return nil
	}
	if len(report.Blockers) > 0 || report.Approval != approval {
		return errDenied
	}
	verify := func(tx *gorm.DB, r review) (d.Evidence, error) {
		b, e := json.Marshal(r)
		if e != nil {
			return d.Evidence{}, e
		}
		b = append(b, '\n')
		if len(b) > 16<<20 {
			return d.Evidence{}, errDenied
		}
		target, e := digest(cfg)
		if e != nil {
			return d.Evidence{}, e
		}
		purpose := "principal-existing"
		if cfg.NewSite != nil {
			purpose = "principal-new"
		}
		scope := d.Scope{Purpose: purpose, Operation: cfg.Operation, Issuer: cfg.Issuer, Tenant: cfg.Tenant, Source: d.SHA(b), Target: target}
		return d.CheckMigration(ctx, trust, reviewPath, scope, b, func(ctx context.Context, raw string) (string, error) {
			var result string
			err := tx.Statement.ConnPool.QueryRowContext(ctx, d.PacketSQL, raw).Scan(&result)
			return result, err
		})
	}
	first, err := verify(db, report)
	if err != nil {
		return errDenied
	}
	if cfg.NewSite != nil {
		fresh, err := store.NewPostgresqlStore(ctx, dsn, nil, false)
		if err != nil {
			return err
		}
		defer fresh.Close(ctx)
		db = fresh.GetDB()
	}
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		r, err := cfg.inspect(ctx, tx, approval, true)
		if err != nil {
			return err
		}
		if r.Applied || len(r.Blockers) > 0 || r.Approval != approval {
			return errDenied
		}
		proof, e := verify(tx, r)
		if e != nil || proof != first {
			return errDenied
		}
		if _, e = tx.Statement.ConnPool.ExecContext(ctx, d.EvidenceDDL); e != nil {
			return e
		}
		if _, e = tx.Statement.ConnPool.ExecContext(ctx, d.EvidenceInsert, proof.Args()...); e != nil {
			return e
		}
		if err := authority.CreateSchema(ctx, tx); err != nil {
			return err
		}
		if err := cfg.apply(ctx, tx, r); err != nil {
			return err
		}
		report, err = cfg.inspect(ctx, tx, approval, false)
		if err != nil {
			return err
		}
		if !report.Applied {
			return errDenied
		}
		return nil
	}, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(report)
}

func digest(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// encoding/json accepts repeated members and matches struct names without
// regard to case. A reviewed plan may never have two interpretations.
func uniqueMembers(d *json.Decoder, depth int) bool {
	if depth > 8 {
		return false
	}
	t, err := d.Token()
	if err != nil {
		return false
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return true
	}
	if delim != '[' && delim != '{' {
		return false
	}
	seen := make(map[string]bool)
	for d.More() {
		if delim == '{' {
			k, err := d.Token()
			key, ok := k.(string)
			key = strings.ToLower(key)
			if !ok || err != nil || seen[key] {
				return false
			}
			seen[key] = true
		}
		if !uniqueMembers(d, depth+1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}
