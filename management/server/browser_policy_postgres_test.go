// browser_policy_postgres_test.go|management/server/browser_policy_postgres_test.go|rev 4.1.0

package server

import (
	"context"
	"flag"
	"testing"

	"github.com/rs/xid"

	"github.com/bitwisexornot/netbranch/management/server/authority"
	nbpeer "github.com/bitwisexornot/netbranch/management/server/peer"
	"github.com/bitwisexornot/netbranch/management/server/store"
	"github.com/bitwisexornot/netbranch/management/server/types"
	"github.com/bitwisexornot/netbranch/shared/auth"
)

var browserPolicyFixture = flag.Bool("browser-policy-fixture", false, "use disposable guest PostgreSQL database browser_policy_fixture")

func TestBrowserPolicyForeignKey(t *testing.T) {
	if !*browserPolicyFixture {
		t.Skip("requires disposable browser_policy_fixture in a PostgreSQL guest")
	}
	ctx := t.Context()
	schema := "browser_" + xid.New().String()
	db, err := store.NewPostgresqlStoreForTests(ctx, "host=/var/run/postgresql dbname=browser_policy_fixture user=postgres sslmode=disable search_path="+schema, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	g := db.GetDB()
	if err := g.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := g.Exec("DROP SCHEMA " + schema + " CASCADE").Error; err != nil {
			t.Error(err)
		}
	}()
	if err := g.Migrator().CreateTable(&types.Policy{}, &types.PolicyRule{}); err != nil {
		t.Fatal(err)
	}
	var active bool
	if err := g.Raw(`SELECT EXISTS(SELECT FROM pg_constraint WHERE conrelid='policy_rules'::regclass
		AND confrelid='policies'::regclass AND contype='f' AND NOT condeferrable)`).Scan(&active).Error; err != nil || !active {
		t.Fatal("missing immediate policy FK", err)
	}
	peer := &nbpeer.Peer{ID: xid.New().String(), AccountID: xid.New().String(), UserID: "10000000-0000-4000-8000-000000000001", Ephemeral: true}
	access := authority.BrowserAccess{SSH: true, SessionKey: "J7K4JgI+WLQGFIbr3xwBHuNHRD8OIdm7LpxyuZ16xn0=", Target: xid.New().String(), User: auth.UserAuth{UserId: peer.UserID, AccountId: peer.AccountID}}
	// Missing identity evidence must fail the final Bind and unwind the
	// preceding writes to both tables, even though the foreign key is valid.
	var staged int
	err = db.ExecuteInTransaction(ctx, func(tx store.Store) error {
		bindErr := commitBrowserAccess(access.WithContext(ctx), tx, peer)
		policies, readErr := tx.GetAccountPolicies(ctx, store.LockingStrengthNone, peer.AccountID)
		if readErr != nil {
			return readErr
		}
		for _, policy := range policies {
			if len(policy.Rules) == 1 && policy.Rules[0].PolicyID == policy.ID {
				staged++
			}
		}
		return bindErr
	})
	if err == nil || staged != 2 {
		t.Fatalf("wanted both policies staged then denied by Bind, staged=%d err=%v", staged, err)
	}
	for _, m := range []any{&types.Policy{}, &types.PolicyRule{}} {
		var count int64
		if err := g.Model(m).Count(&count).Error; err != nil || count != 0 {
			t.Fatalf("rollback left %d rows of %T: %v", count, m, err)
		}
	}
	if err := db.ExecuteInTransaction(ctx, func(tx store.Store) error {
		return createBrowserPolicies(ctx, tx, peer, access)
	}); err != nil {
		t.Fatal(err)
	}
	policies, err := db.GetAccountPolicies(ctx, store.LockingStrengthNone, peer.AccountID)
	if err != nil || len(policies) != 2 {
		t.Fatal("missing new policies", err)
	}
	seen := map[types.PolicyRuleProtocolType]bool{}
	for _, p := range policies {
		if p.PublicID == "" || p.ID == "" || p.PublicID == p.ID || len(p.Rules) != 1 {
			t.Fatal("missing policy identity or association")
		}
		r := p.Rules[0]
		if seen[r.Protocol] || r.PolicyID != p.ID || r.SourceResource.ID != peer.ID || r.DestinationResource.ID != access.Target || r.AuthorizedUser != peer.UserID {
			t.Fatal("incorrect rule association")
		}
		seen[r.Protocol] = true
		if r.Protocol == types.PolicyRuleProtocolNetbranchSSH && r.SessionPubKey != "" || r.Protocol == types.PolicyRuleProtocolNetbranchVNC && r.SessionPubKey != access.SessionKey {
			t.Fatal("incorrect session key binding")
		}
	}
	if !seen[types.PolicyRuleProtocolNetbranchSSH] || !seen[types.PolicyRuleProtocolNetbranchVNC] {
		t.Fatal("missing SSH or VNC")
	}
}
