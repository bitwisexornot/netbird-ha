// main.go|management/tools/issuer-sync/main.go|rev 2.1.0
//go:build unix

package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	_ "github.com/jackc/pgx/v5/stdlib"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

func main() {
	path := flag.String("config", "", "absolute protected reader JSON path")
	action := flag.String("action", "", "probe, ready, init, enable-sponsors, run, once or snapshot")
	flag.Parse()
	if err := run(*path, *action); err != nil {
		fmt.Fprintln(os.Stderr, "issuer reader:", err)
		if *action == "run" && !errors.Is(err, issuerstate.ErrUnavailable) {
			os.Exit(2) // terminal configuration, refusal, or retained-state fault
		}
		os.Exit(1)
	}
}
func run(path, action string) error {
	raw, e := transport.ReadFile(path, true)
	if e != nil {
		return e
	}
	var cfg issuerstate.Config
	if flag.NArg() != 0 || transport.Decode(raw, &cfg) != nil {
		return issuerstate.ErrInvalid
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if action == "probe" {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		n, e := issuerstate.Probe(ctx, cfg)
		if e == nil {
			_, e = fmt.Fprintf(os.Stdout, "verified read-only stream through cursor %d\n", n)
		}
		return e
	}
	// The reader owns its database connection. Reject libpq/pgx overrides and
	// require a fully specified, single-host verified connection.
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PG") {
			return issuerstate.ErrInvalid
		}
	}
	raw, e = transport.ReadFile(cfg.DSNFile, true)
	if e != nil {
		return e
	}
	defer clear(raw)
	dsn, e := connectionString(raw)
	if e != nil {
		return e
	}
	db, e := sql.Open("pgx", dsn)
	if e != nil {
		return issuerstate.ErrInvalid // driver validates connection syntax here; dialing happens in Run
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	if action == "ready" {
		now, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return ready(now, db, cfg.Scope, cfg.Anchor())
	}
	return superviseReader(ctx, action, func(attempt context.Context) error {
		return issuerstate.Run(attempt, db, cfg, action)
	})
}

// Match peer identity to the service account and reject replaceable socket paths.
// The local alternative never negotiates unauthenticated TCP.
func connectionString(raw []byte) (string, error) {
	if strings.HasPrefix(strings.TrimSpace(string(raw)), "{") {
		var local struct {
			Socket   string `json:"socket"`
			Port     int    `json:"port"`
			Database string `json:"database"`
			User     string `json:"user"`
		}
		valid := regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,62}$`)
		if transport.Decode(raw, &local) != nil || !valid.MatchString(local.Database) || !valid.MatchString(local.User) ||
			local.Port < 1 || local.Port > 65535 || !regexp.MustCompile(`^/run/[a-zA-Z0-9_./-]+$`).MatchString(local.Socket) || filepath.Clean(local.Socket) != local.Socket {
			return "", issuerstate.ErrInvalid
		}
		caller, e := user.Current()
		if e != nil || caller.Username != local.User || caller.Uid == "0" || caller.Username == "postgres" {
			return "", issuerstate.ErrInvalid
		}
		owner, e := user.Lookup("postgres")
		if e != nil {
			return "", issuerstate.ErrInvalid
		}
		for d := local.Socket; d != "/"; d = filepath.Dir(d) {
			f, e := os.Lstat(d)
			if e != nil || !f.IsDir() || f.Mode().Perm()&0022 != 0 {
				return "", issuerstate.ErrInvalid
			}
			stat, ok := f.Sys().(*syscall.Stat_t)
			if !ok || (stat.Uid != 0 && fmt.Sprint(stat.Uid) != owner.Uid) {
				return "", issuerstate.ErrInvalid
			}
		}
		return fmt.Sprintf("host=%s user=%s port=%d dbname=%s sslmode=disable connect_timeout=5", local.Socket, local.User, local.Port, local.Database), nil
	}
	dsn := strings.TrimSpace(string(raw))
	u, e := url.Parse(dsn)
	if e != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" || u.Hostname() == "" || u.Port() == "" ||
		strings.Contains(u.Host, ",") || u.User == nil || u.User.Username() == "" || u.Path == "" || u.Path == "/" || u.Fragment != "" {
		return "", issuerstate.ErrInvalid
	}
	pass, _ := u.User.Password()
	params, e := url.ParseQuery(u.RawQuery)
	if e != nil || params.Get("sslmode") != "verify-full" || pass == "" {
		return "", issuerstate.ErrInvalid
	}
	for k, v := range params {
		if len(v) != 1 || k != "sslmode" && k != "sslrootcert" {
			return "", issuerstate.ErrInvalid
		}
	}
	if _, err := transport.ReadFile(params.Get("sslrootcert"), false); err != nil {
		return "", err
	}
	return dsn + "&connect_timeout=5", nil
}
