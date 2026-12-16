// initial_test.go|management/tools/principal-migrate/initial_test.go|rev 4.0.0

//go:build linux

package main

import (
	"testing"

	"github.com/google/uuid"

	"github.com/netbirdio/netbird/management/server/types"
)

func TestFreshBindings(t *testing.T) {
	p := principal{Account: "site", User: "owner", Subject: uuid.NewString()}
	u := principal{Account: "site", User: "member", Subject: uuid.NewString()}
	cfg := configuration{Version: 1, Operation: uuid.NewString(), Tenant: "tenant", Issuer: "https://auth.example", NewSite: &p, InitialUsers: []principal{u}, ICMPMembers: []string{p.User, u.User}}
	r := review{Plan: cfg}
	r.validate()
	if len(r.Blockers) != 0 || len(cfg.entries()) != 2 || cfg.entries()[1].Role != "user" {
		t.Fatal("valid initial membership refused")
	}
	for _, members := range [][]string{{p.User}, {p.User, p.User}, {p.User, "absent"}} {
		bad := cfg
		bad.ICMPMembers = members
		if bad.validInitialUsers() {
			t.Fatal("invalid policy member accepted")
		}
	}
	for _, other := range []principal{p, {"other", u.User, u.Subject}, {p.Account, u.User, p.Subject}, {p.Account, p.User, u.Subject}, {p.Account, u.User, "invalid"}} {
		bad := cfg
		bad.InitialUsers = []principal{other}
		bad.ICMPMembers = nil
		if bad.validInitialUsers() {
			t.Fatal("duplicate, invalid or foreign identity accepted")
		}
	}
	a := &types.Account{Id: p.Account, UsersG: []types.User{{Id: p.User}, {Id: u.User}, {Id: "outsider"}}}
	cfg.addICMPGroup(a)
	if len(a.GroupsG) != 1 || len(a.Policies) != 1 || len(a.UsersG[2].AutoGroups) != 0 {
		t.Fatal("scope escaped enrollment")
	}
	id := a.GroupsG[0].ID
	for _, user := range a.UsersG[:2] {
		if len(user.AutoGroups) != 1 || user.AutoGroups[0] != id {
			t.Fatal("incorrect grant")
		}
	}
	rule := a.Policies[0].Rules[0]
	if !rule.Bidirectional || rule.Protocol != types.PolicyRuleProtocolICMP || rule.Action != types.PolicyTrafficActionAccept || rule.Sources[0] != id || rule.Destinations[0] != id {
		t.Fatal("unexpected rule")
	}
}
