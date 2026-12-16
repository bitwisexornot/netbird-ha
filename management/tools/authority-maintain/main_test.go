// main_test.go|management/tools/authority-maintain/main_test.go|rev 2.0.0

package main

import (
	"flag"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	d "github.com/bitwisexornot/netbranch/management/server/deployment"
)

var testDSN = flag.String("authority-test-dsn-file", "", "protected disposable guest DSN")

func TestBindingEffects(t *testing.T) {
	if *testDSN == "" {
		t.Skip("requires a disposable PostgreSQL guest")
	}
	ctx := t.Context()
	c, err := d.Primary(ctx, *testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	tx, err := c.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && err != pgx.ErrTxClosed {
			t.Error(err)
		}
	}()
	if _, err = tx.Exec(ctx, `CREATE TEMP TABLE users(id text PRIMARY KEY,account_id text,role text,blocked boolean DEFAULT false,pending_approval boolean DEFAULT false,is_service_user boolean DEFAULT false);
 CREATE TEMP TABLE authority_bindings(subject uuid PRIMARY KEY,account_id text,user_id text UNIQUE,approved_role text,previous_issuer text,fenced_at bigint,disabled boolean DEFAULT false,conflicted boolean DEFAULT false);
 CREATE TEMP TABLE authority_tombstones(subject uuid PRIMARY KEY,operation_id uuid);
 INSERT INTO users(id,account_id,role) VALUES ('one','alpha','owner'),('two','alpha','user'),('three','beta','user')`); err != nil {
		t.Fatal(err)
	}
	a, b, z := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err = tx.Exec(ctx, `INSERT INTO authority_bindings(subject,account_id,user_id,approved_role) VALUES ($1,'alpha','one','owner'),($2,'beta','three','user')`, a, z); err != nil {
		t.Fatal(err)
	}
	op := change{Purpose: "transfer", Account: "alpha", Subject: a, Role: "owner", User: "one", Successor: z}
	if apply(ctx, tx, op) == nil {
		t.Fatal("cross-account transfer")
	}
	if err = apply(ctx, tx, change{Purpose: "append", Account: "alpha", Subject: b, User: "two", Role: "user"}); err != nil {
		t.Fatal(err)
	}
	op.Successor = b
	if err = apply(ctx, tx, op); err != nil {
		t.Fatal(err)
	}
	var count int
	if tx.QueryRow(ctx, `SELECT count(*) FROM users JOIN authority_bindings ON user_id=id WHERE users.account_id='alpha' AND role='owner' AND approved_role=role AND subject=$1`, b).Scan(&count) != nil || count != 1 {
		t.Fatal("lost owner")
	}
	op.Purpose = "disable"
	if apply(ctx, tx, op) != nil || apply(ctx, tx, op) == nil {
		t.Fatal("disable or replay")
	}
	op.Purpose = "tombstone"
	op.Operation = uuid.NewString()
	if apply(ctx, tx, op) != nil || tx.QueryRow(ctx, `SELECT count(*) FROM authority_tombstones WHERE subject=$1`, a).Scan(&count) != nil || count != 1 {
		t.Fatal("missing tombstone")
	}
}
