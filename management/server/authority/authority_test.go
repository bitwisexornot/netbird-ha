// authority_test.go|management/server/authority/authority_test.go|rev 1.0.0

package authority

import (
	"errors"
	"flag"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/bitwisexornot/netbranch/shared/auth"
)

var dsnFile = flag.String("authority-test-dsn-file", "", "protected PostgreSQL DSN in a disposable QEMU guest")

const (
	issuer  = "https://issuer.example"
	subject = "6fa6b071-df83-4eb7-815f-9d279e32ee4d"
)

func fixture(t *testing.T) (*Store, *gorm.DB) {
	t.Helper()
	if *dsnFile == "" {
		t.Skip("requires a disposable PostgreSQL QEMU guest with -authority-test-dsn-file")
	}
	info, err := os.Stat(*dsnFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("provide a protected DSN")
	}
	raw, err := os.ReadFile(*dsnFile)
	if err != nil {
		t.Fatal("cannot read DSN")
	}
	cfg, err := pgx.ParseConfig(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal("invalid DSN")
	}
	control := stdlib.OpenDB(*cfg)
	schema := "authority_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := control.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal("cannot create disposable schema")
	}
	t.Cleanup(func() {
		if _, err := control.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error("cannot drop disposable schema")
		}
		control.Close()
	})
	cfg.RuntimeParams["search_path"] = schema
	pool := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { pool.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: pool}))
	if err != nil {
		t.Fatal("cannot initialize database")
	}
	ctx := t.Context()
	s, err := New(db, "site", issuer, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if s.Ready(ctx) == nil {
		t.Fatal("empty database accepted")
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		for _, stmt := range []string{
			`CREATE TABLE accounts (id text PRIMARY KEY, settings_jwt_groups_enabled bool DEFAULT true,
               settings_jwt_groups_claim_name text DEFAULT 'groups', settings_jwt_allow_groups text DEFAULT '[]',
               settings_peer_login_expiration_enabled bool DEFAULT true, settings_peer_login_expiration bigint DEFAULT 3600000000000,
               network_serial bigint DEFAULT 0)`,
			`CREATE TABLE users(id text PRIMARY KEY, account_id text, role text, blocked bool DEFAULT false,
               pending_approval bool DEFAULT false, is_service_user bool DEFAULT false)`,
			`CREATE TABLE peers(id text PRIMARY KEY, account_id text, user_id text, key text UNIQUE,
               peer_status_login_expired bool DEFAULT false, peer_status_requires_approval bool DEFAULT false,
               login_expiration_enabled bool DEFAULT true,last_login timestamptz DEFAULT now())`,
			`CREATE TABLE groups(id text PRIMARY KEY, account_id text, name text, issued text)`,
			`INSERT INTO accounts(id) VALUES('account')`,
			`INSERT INTO users(id,account_id,role) VALUES('owner','account','owner'),('other','account','user')`,
			`INSERT INTO groups VALUES('g1','account','Engineering','jwt'),('g2','account','Admin','api')`,
		} {
			if err := tx.Exec(stmt).Error; err != nil {
				return err
			}
		}
		if err := CreateSchema(ctx, tx); err != nil {
			return err
		}
		// Exercise the base principal and lease primitives in isolation, before
		// the fixture attaches any signed streams.
		if err := tx.Exec("ALTER TABLE authority_site DROP CONSTRAINT authority_site_version_check").Error; err != nil {
			return err
		}
		for _, stmt := range []string{
			`INSERT INTO authority_site(version,operation_id,tenant,issuer,plan_sha256,approval_sha256,before_counts,after_counts)
               VALUES(1,gen_random_uuid(),'site','https://issuer.example','a','b','{}','{}')`,
			`INSERT INTO authority_bindings(subject,account_id,user_id,previous_issuer,approved_role)
               VALUES('6fa6b071-df83-4eb7-815f-9d279e32ee4d','account','owner','old','owner')`,
			`INSERT INTO authority_groups VALUES('account','Engineering','g1')`,
		} {
			if err := tx.Exec(stmt).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	return s, db
}

func assertion() auth.UserAuth {
	return auth.UserAuth{Issuer: issuer, Subject: subject, Audience: "netbranch-cli", TokenID: uuid.NewString(),
		IssuedAt: time.Now().UTC().Truncate(time.Second).Add(-time.Minute), ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(10 * time.Minute),
		Groups: []string{"Admin", "Engineering", "Unknown"}}
}

func reconcile(t *testing.T, db *gorm.DB, u auth.UserAuth) {
	t.Helper()
	if err := db.Transaction(func(tx *gorm.DB) error { return CheckGroupFence(t.Context(), tx, u) }); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorityEpoch(t *testing.T) {
	s, db := fixture(t)
	ctx := t.Context()
	d := strings.Repeat("a", 64)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Go(func() {
			if err := s.AcceptEpoch(ctx, issuer, 10, d); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	second, _ := New(db, "site", issuer, time.Minute)
	for _, v := range []struct {
		iss    string
		n      int64
		digest string
	}{{issuer, 9, d}, {issuer, 10, strings.Repeat("f", 64)}, {"https://other.example", 11, d}, {issuer, 11, "invalid"}} {
		if second.AcceptEpoch(ctx, v.iss, v.n, v.digest) == nil {
			t.Fatal("epoch guard bypassed")
		}
	}
	if err := second.AcceptEpoch(ctx, issuer, 11, d); err != nil {
		t.Fatal(err)
	}
	if s.AcceptEpoch(ctx, issuer, 10, d) == nil {
		t.Fatal("stale epoch accepted")
	}
}

func TestAuthorityBindingAndGroups(t *testing.T) {
	s, db := fixture(t)
	ctx := t.Context()
	a := assertion()
	user, err := s.Resolve(ctx, a)
	if err != nil || user.AccountId != "account" || user.UserId != "owner" || len(user.Groups) != 1 || user.Groups[0] != "Engineering" {
		t.Fatal("reviewed map did not resolve", err)
	}
	if CheckGroupFence(ctx, db, user) == nil {
		t.Fatal("nontransactional reconciliation permitted")
	}
	reconcile(t, db, user)
	a.Groups = []string{"Unknown", "Engineering", "Admin"}
	normalized, err := s.Resolve(ctx, a)
	if err != nil || len(normalized.Groups) != 1 || normalized.Groups[0] != "Engineering" || a.Groups[0] != "Unknown" || a.Groups[2] != "Admin" {
		t.Fatal("permutation must not change the snapshot or mutate the assertion", err)
	}
	a.Groups = nil
	denied, err := s.Resolve(ctx, a)
	if !errors.Is(err, ErrGroupWithdrawal) || len(denied.Groups) != 0 {
		t.Fatal("same-second divergent grants not fenced", err)
	}
	reconcile(t, db, denied)
	if db.Transaction(func(tx *gorm.DB) error { return CheckGroupFence(ctx, tx, user) }) == nil {
		t.Fatal("delayed write accepted")
	}
	a.Groups = []string{"Admin", "Engineering", "Unknown"}
	if _, err := s.Resolve(ctx, a); !errors.Is(err, ErrGroupWithdrawal) {
		t.Fatal("conflict reopened")
	}
	a.IssuedAt = a.IssuedAt.Add(time.Second)
	if _, err := s.Resolve(ctx, a); err != nil {
		t.Fatal(err)
	}
	a.IssuedAt = a.IssuedAt.Add(-time.Second)
	if _, err := s.Resolve(ctx, a); err == nil {
		t.Fatal("older assertion accepted")
	}
	a.IssuedAt = a.IssuedAt.Add(2 * time.Second)
	if err := db.Exec(`UPDATE accounts SET settings_jwt_allow_groups='["Engineering"]'`).Error; err != nil {
		t.Fatal(err)
	}
	a.Groups = nil
	if _, err := s.Resolve(ctx, a); !errors.Is(err, ErrGroupWithdrawal) {
		t.Fatal("empty allow-list membership accepted")
	}
	a.IssuedAt = a.IssuedAt.Add(time.Second)
	a.Groups = make([]string, 64)
	if _, err := s.Resolve(ctx, a); !errors.Is(err, ErrGroupWithdrawal) {
		t.Fatal("ambiguous at-cap access accepted")
	}
	a.Subject = uuid.NewString()
	if _, err := s.Resolve(ctx, a); err == nil {
		t.Fatal("unbound identity linked")
	}
	a = assertion()
	a.IssuedAt = time.Now().Truncate(time.Second)
	if err := db.Exec("UPDATE users SET blocked=true").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := s.Resolve(ctx, a); err == nil {
		t.Fatal("blocked principal accepted")
	}
}

func TestAuthorityReceipts(t *testing.T) {
	s, db := fixture(t)
	ctx := t.Context()
	a := assertion()
	u, err := s.Resolve(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	reconcile(t, db, u)
	if err := db.Exec("INSERT INTO peers(id,account_id,user_id,key) VALUES('other-peer','account','other','owned')").Error; err != nil {
		t.Fatal(err)
	}
	intent := []byte("register-intent")
	if _, err := s.Begin(ctx, u, uuid.NewString(), "owned", "register", intent); err == nil {
		t.Fatal("existing peer owner switch")
	}
	dashboard := u
	dashboard.Audience = "netbranch-dashboard"
	if _, err := s.Begin(ctx, dashboard, uuid.NewString(), "key", "register", intent); err == nil {
		t.Fatal("dashboard admission")
	}
	second, _ := New(db, "site", issuer, 10*time.Minute)
	results := make(chan *Claim, 2)
	for _, node := range []*Store{s, second} {
		go func() { c, _ := node.Begin(ctx, u, uuid.NewString(), "key", "register", intent); results <- c }()
	}
	c, r := <-results, <-results
	if (c == nil) == (r == nil) {
		t.Fatal("expected one reservation across nodes")
	}
	if c == nil {
		c = r
	}
	if _, err := s.Lease(ctx, "key"); err == nil {
		t.Fatal("pending reservation has lease")
	}
	if _, err := second.ReceiptStatus(ctx, "key", c.operation, "register"); err == nil {
		t.Fatal("pending operation recovered")
	}
	if _, err := s.Begin(ctx, u, c.operation, "key", "register", intent); !errors.Is(err, ErrPending) {
		t.Fatal("pending retry accepted", err)
	}
	create := func(tx *gorm.DB) error {
		if err := c.LockPeer(ctx, tx, "key", "register"); err != nil {
			return err
		}
		if err := tx.Exec("INSERT INTO peers(id,account_id,user_id,key) VALUES('peer','account','owner','key')").Error; err != nil {
			return err
		}
		return c.CommitPeer(ctx, tx, "peer", "key")
	}
	rollback := errors.New("simulated peer write rollback")
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := create(tx); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal("unexpected transaction error", err)
	}
	if c.Commit(ctx, "peer") == nil {
		t.Fatal("rolled back enrollment granted")
	}
	if err := db.Transaction(create); err != nil {
		t.Fatal(err)
	}
	if err := c.Commit(ctx, "peer"); err != nil {
		t.Fatal(err)
	}
	retry, err := second.Begin(ctx, u, c.operation, "key", "register", intent)
	if err != nil || !retry.Committed || !retry.Deadline.Equal(c.Deadline) {
		t.Fatal("receipt recovery", err)
	}
	if _, err := s.Begin(ctx, u, c.operation, "key", "register", []byte("changed")); err == nil {
		t.Fatal("changed payload accepted")
	}
	if _, err := s.Begin(ctx, u, uuid.NewString(), "other", "register", intent); err == nil {
		t.Fatal("jti reused on another peer")
	}
	if _, err := s.Lease(ctx, "key"); err != nil {
		t.Fatal(err)
	}
	a.TokenID = uuid.NewString()
	a.IssuedAt = a.IssuedAt.Add(time.Second)
	u, err = s.Resolve(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	reconcile(t, db, u)
	extension, err := s.Begin(ctx, u, uuid.NewString(), "key", "extend", []byte("extend-intent"))
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Withdraw(ctx, "key"); err != nil {
		t.Fatal(err)
	}
	if err := db.Transaction(func(tx *gorm.DB) error { return extension.LockPeer(ctx, tx, "key", "extend") }); err == nil {
		t.Fatal("late extension revived lease")
	}
	if _, err := s.Lease(ctx, "key"); err == nil {
		t.Fatal("withdrawn lease usable")
	}
	if c.Commit(ctx, "peer") == nil {
		t.Fatal("withdrawn receipt revived lease")
	}
}

func TestAuthoritySweepAndExtension(t *testing.T) {
	s, db := fixture(t)
	ctx := t.Context()
	a := assertion()
	fresh := func(kind string) *Claim {
		a.TokenID = uuid.NewString()
		a.IssuedAt = a.IssuedAt.Add(time.Second)
		u, err := s.Resolve(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		reconcile(t, db, u)
		c, err := s.Begin(ctx, u, uuid.NewString(), "key", kind, []byte(kind))
		if err != nil {
			t.Fatal(err)
		}
		err = db.Transaction(func(tx *gorm.DB) error {
			if err := c.LockPeer(ctx, tx, "key", kind); err != nil {
				return err
			}
			if kind == "register" {
				if err := tx.Exec("INSERT INTO peers(id,account_id,user_id,key) VALUES('peer','account','owner','key')").Error; err != nil {
					return err
				}
			} else if err := tx.Exec("UPDATE peers SET last_login=now() WHERE id='peer'").Error; err != nil {
				return err
			}
			return c.CommitPeer(ctx, tx, "peer", "key")
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Commit(ctx, "peer"); err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := fresh("register")
	if d, err := s.ReceiptStatus(ctx, "key", first.operation, "register"); err != nil || !d.Equal(first.Deadline) {
		t.Fatal("registration status", err)
	}
	for _, tc := range [][3]string{{"other", first.operation, "register"}, {"key", first.operation, "extend"},
		{"key", uuid.NewString(), "register"}, {"key", first.operation, "unexpected"}, {"key", "invalid", "register"}} {
		if _, err := s.ReceiptStatus(ctx, tc[0], tc[1], tc[2]); err == nil {
			t.Fatal("unrelated receipt disclosed")
		}
	}
	work, err := s.Sweep(ctx)
	if err != nil || work["account"] != 1 {
		t.Fatal("admission not scheduled", err)
	}
	if err := s.Acknowledge(ctx, "account", 1); err != nil {
		t.Fatal(err)
	}
	work, err = s.Sweep(ctx)
	if err != nil || len(work) != 0 {
		t.Fatal("redundant serial bump", err)
	}
	renewed := fresh("extend")
	if _, err := s.ReceiptStatus(ctx, "key", first.operation, "register"); err == nil {
		t.Fatal("superseded receipt recovered")
	}
	if d, err := s.ReceiptStatus(ctx, "key", renewed.operation, "extend"); err != nil || !d.Equal(renewed.Deadline) {
		t.Fatal("extension status", err)
	}
	if !renewed.Deadline.After(first.Deadline) || first.Commit(ctx, "peer") == nil {
		t.Fatal("stale extension result")
	}
	work, err = s.Sweep(ctx)
	if err != nil || work["account"] != 2 {
		t.Fatal("renewal not scheduled", err)
	}
	if err := db.Exec("UPDATE authority_leases SET deadline=now()-interval '1 second'").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lease(ctx, "key"); err == nil {
		t.Fatal("expired peer remained visible")
	}
	if _, err := s.ReceiptStatus(ctx, "key", renewed.operation, "extend"); err == nil {
		t.Fatal("expired receipt recovered")
	}
	work, err = s.Sweep(ctx)
	if err != nil || work["account"] != 3 {
		t.Fatal("expiry not scheduled", err)
	}
	if err := s.Acknowledge(ctx, "account", 2); err != nil {
		t.Fatal(err)
	}
	work, err = s.Sweep(ctx)
	if err != nil || work["account"] != 3 {
		t.Fatal("stale acknowledgement cleared expiry", err)
	}
	if err := s.Acknowledge(ctx, "account", 3); err != nil {
		t.Fatal(err)
	}
}

func TestAuthoritySuspensionFence(t *testing.T) {
	s, db := fixture(t)
	ctx := t.Context()
	a := assertion()
	u, err := s.Resolve(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	reconcile(t, db, u)
	c, err := s.Begin(ctx, u, uuid.NewString(), "key", "register", []byte("intent"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := c.LockPeer(ctx, tx, "key", "register"); err != nil {
			return err
		}
		if err := tx.Exec("INSERT INTO peers(id,account_id,user_id,key) VALUES('peer','account','owner','key')").Error; err != nil {
			return err
		}
		return c.CommitPeer(ctx, tx, "peer", "key")
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Commit(ctx, "peer"); err != nil {
		t.Fatal(err)
	}
	u.TokenID = uuid.NewString()
	pending, err := s.Begin(ctx, u,
		uuid.NewString(), "another", "register", []byte("intent"))
	if err != nil {
		t.Fatal(err)
	}
	// Both updates finish before the next map sweep.
	for _, query := range []string{"UPDATE users SET blocked=true WHERE id='owner'", "UPDATE users SET blocked=false WHERE id='owner'"} {
		if err := db.Exec(query).Error; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Lease(ctx, "key"); err == nil {
		t.Fatal("unblock revived the previous lease")
	}
	if _, err := s.Resolve(ctx, a); err == nil {
		t.Fatal("pre-suspension bearer accepted")
	}
	var outcome string
	if err := db.Raw("SELECT outcome FROM authority_receipts WHERE operation_id=?", pending.operation).Scan(&outcome).Error; err != nil || outcome != "withdrawn" {
		t.Fatal("pending receipt survived suspension", err)
	}
	for _, query := range []string{"UPDATE authority_bindings SET disabled=true", "UPDATE authority_bindings SET disabled=false"} {
		if err := db.Exec(query).Error; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Resolve(ctx, a); err == nil {
		t.Fatal("pre-disablement bearer accepted")
	}
}

func TestUnreviewedRoleDrift(t *testing.T) {
	s, db := fixture(t)
	// A binding can drift without directly changing the local user. In
	// this case neither the age fence nor user-change trigger can save us.
	if err := db.Exec(`UPDATE authority_bindings SET approved_role='user' WHERE subject=?`, subject).Error; err != nil {
		t.Fatal(err)
	}
	if s.Ready(t.Context()) == nil {
		t.Fatal("unreviewed owner accepted at startup")
	}
	for _, audience := range []string{"netbranch-dashboard", "netbranch-cli"} {
		user := assertion()
		user.Audience = audience
		if _, err := s.Resolve(t.Context(), user); !errors.Is(err, ErrDenied) {
			t.Fatalf("%s accepted mismatched role or unexpected error: %v", audience, err)
		}
	}
}
