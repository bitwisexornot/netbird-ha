// roles_test.go|management/server/workload/roles_test.go|rev 2.1.0
package workload

import (
	"context"
	"database/sql"
	_ "embed"
	"strings"
	"testing"
)

//go:embed roles.sql
var roleGrants string

func TestDatabaseDuties(t *testing.T) {
	ctx := context.Background()
	m := fixtures()
	profile := key()
	cleanup := func() {}
	// Drop disposable principals only after their database has been removed.
	t.Cleanup(func() { cleanup() })
	db := databaseFixture(t, m, profile)
	db.SetMaxOpenConns(1)
	var name string
	must(t, db.QueryRow("SELECT current_database()").Scan(&name))
	assert(t, strings.HasPrefix(name, "private_v2_"))
	grants := roleGrants
	var created []string
	cleanup = func() {
		db, e := sql.Open("pgx", "host=/var/run/postgresql user=postgres sslmode=disable dbname=postgres")
		must(t, e)
		defer db.Close()
		for _, r := range created {
			_, e = db.Exec("DROP ROLE " + r)
			must(t, e)
		}
	}
	for _, role := range []string{"executor", "importer", "custodian", "reader"} {
		label := name + "_" + role
		_, e := db.Exec("CREATE ROLE " + label + " NOLOGIN NOINHERIT")
		must(t, e)
		created = append(created, label)
		grants = strings.ReplaceAll(grants, `:"`+role+`"`, label)
	}
	_, e := db.Exec(grants)
	must(t, e)
	assume := func(role string) {
		_, e = db.Exec("RESET SESSION AUTHORIZATION")
		must(t, e)
		if role != "" {
			_, e = db.Exec("SET SESSION AUTHORIZATION " + name + "_" + role)
			must(t, e)
		}
	}
	s := m.makeDuty("machine")
	s.db = db
	s.profileHash = profile
	s.cfg.Executor = name + "_executor"
	s.remote = &stub{db: db, sign: s.signer}
	registerSponsor(t, s)
	assume("importer")
	must(t, s.Import(ctx))
	assume("executor")
	assert(t, s.Import(ctx) != nil)
	assert(t, s.limit(ctx, "10.20.30.40"))
	g := s.cfg.Grant
	for _, act := range []string{"machine_enroll", "machine_connect"} {
		op, e := s.challenge(ctx, newOperation(g, act))
		must(t, e)
		proof, e := op.sign(m.binding, g, m.sign, m.peer)
		must(t, e)
		_, e = s.use(ctx, proof, nil)
		must(t, e)
	}
	_, e = db.Exec("INSERT INTO credential_v2.retired(credential,reason) VALUES($1,'lost')", g.ID)
	assert(t, e != nil)
	assume("")
	var live int
	must(t, db.QueryRow("SELECT count(*) FROM credential_v2.machine_epochs").Scan(&live))
	assert(t, live == 1)
	_, e = db.Exec("INSERT INTO peers VALUES('collision',$1,'local-user','local-account')", peerText(g))
	assert(t, e != nil)
	assume("custodian")
	_, e = db.Exec("INSERT INTO credential_v2.retired(credential,reason) VALUES($1,'lost')", g.ID)
	must(t, e)
	assume("executor")
	_, e = s.challenge(ctx, newOperation(g, "machine_connect"))
	assert(t, e != nil)
	assume("reader")
	var state string
	must(t, db.QueryRow("SELECT state FROM credential_v2.inventory WHERE credential=$1", g.ID).Scan(&state))
	assert(t, state == "lost")
	_, e = db.Exec("SELECT * FROM credential_v2.verifiers")
	assert(t, e != nil)
	assume("")
	must(t, db.QueryRow("SELECT count(*) FROM credential_v2.machine_epochs").Scan(&live))
	assert(t, live == 0)
}

func TestConcurrentPeerClaim(t *testing.T) {
	m := fixtures()
	s := m.makeDuty("machine")
	db := databaseFixture(t, m, s.profileHash)
	s.db = db
	registerSponsor(t, s)
	g := s.cfg.Grant
	result := make(chan error, 2)
	go func() { result <- s.Import(context.Background()) }()
	go func() {
		_, e := db.Exec("INSERT INTO peers VALUES('contended',$1,'local-user','local-account')", peerText(g))
		result <- e
	}()
	first, second := <-result, <-result
	assert(t, (first == nil) != (second == nil))
	var count int
	must(t, db.QueryRow("SELECT (SELECT count(*) FROM peers WHERE key=$1)+(SELECT count(*) FROM credential_v2.grants WHERE peer_hash=$2)", peerText(g), g.peer()).Scan(&count))
	assert(t, count == 1)
}

func TestCredentialReadiness(t *testing.T) {
	db := databaseFixture(t, fixtures(), key())
	ctx := t.Context()
	assert(t, VerifySchema(ctx, db))
	_, err := db.Exec("ALTER TABLE public.peers DISABLE TRIGGER preserve_peer_class")
	must(t, err)
	assert(t, !VerifySchema(ctx, db))
	_, err = db.Exec("ALTER TABLE public.peers ENABLE TRIGGER preserve_peer_class")
	must(t, err)
	assert(t, VerifySchema(ctx, db))
	_, err = db.Exec("ALTER FUNCTION credential_v2.terminal() RESET search_path")
	must(t, err)
	assert(t, !VerifySchema(ctx, db))
}
