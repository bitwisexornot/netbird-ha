// review.go|management/tools/principal-migrate/review.go|rev 4.0.0

//go:build linux

package main

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rs/xid"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/server/authority"
	"github.com/netbirdio/netbird/management/server/types"
)

type review struct {
	Database  string                       `json:"database"`
	Plan      configuration                `json:"plan"`
	Inventory map[string][]json.RawMessage `json:"inventory,omitempty"`
	Blockers  []string                     `json:"blockers"`
	Approval  string                       `json:"approvalSHA256"`
	Applied   bool                         `json:"applied"`
	Before    map[string]int               `json:"beforeCounts"`
	After     map[string]int               `json:"afterCounts,omitempty"`
}

// Static column lists intentionally omit names, email, bearer hashes, key
// material and invitation secrets. Row order is part of the approval digest.
const inventoryPATColumns = `SELECT id,user_id,created_by,expiration_date FROM personal_access_tokens`

var inventoryQueries = map[string]string{
	"accounts": `SELECT id,settings_jwt_groups_enabled,settings_jwt_groups_claim_name,settings_jwt_allow_groups,
        settings_groups_propagation_enabled FROM accounts`,
	"principals":           `SELECT id,account_id,role,issued,is_service_user,blocked,pending_approval,auto_groups FROM users`,
	"peers":                `SELECT id,account_id,user_id,peer_status_login_expired,peer_status_requires_approval FROM peers`,
	"groups":               `SELECT id,account_id,name,issued FROM groups`,
	"groupPeers":           `SELECT group_id,account_id,peer_id FROM group_peers`,
	"invitations":          `SELECT id,account_id,created_by,role,auto_groups,expires_at FROM user_invites`,
	"personalAccessTokens": inventoryPATColumns,
	"setupKeys":            `SELECT id,account_id,revoked,used_times,last_used,expires_at FROM setup_keys`,
}

func load(ctx context.Context, tx gorm.ConnPool, exists bool) (map[string][]json.RawMessage, map[string]int, error) {
	inventory := make(map[string][]json.RawMessage)
	counts := make(map[string]int)
	for key, query := range inventoryQueries {
		var items []json.RawMessage
		if exists {
			var raw []byte
			if err := tx.QueryRowContext(ctx, "SELECT COALESCE(jsonb_agg(to_jsonb(i) ORDER BY to_jsonb(i)),'[]') FROM ("+query+") i").Scan(&raw); err != nil {
				return nil, nil, err
			}
			if err := json.Unmarshal(raw, &items); err != nil {
				return nil, nil, err
			}
		} else {
			items = []json.RawMessage{}
		}
		inventory[key] = items
		counts[key] = len(items)
	}
	return inventory, counts, nil
}

func (cfg configuration) inspect(ctx context.Context, db *gorm.DB, approval string, lock bool) (review, error) {
	tx := db.Statement.ConnPool
	r := review{Plan: cfg, Blockers: []string{}}
	if _, err := tx.ExecContext(ctx, "SET LOCAL TIME ZONE 'UTC'"); err != nil {
		return r, err
	}
	if lock {
		if _, err := tx.ExecContext(ctx, `LOCK TABLE accounts,users,peers,groups,group_peers,user_invites,
            personal_access_tokens,setup_keys IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return r, err
		}
	}
	var exists, applied bool
	err := tx.QueryRowContext(ctx, `SELECT current_database() || '/' || current_schema() || '/' ||
        (SELECT oid::text FROM pg_database WHERE datname=current_database()),
        to_regclass('accounts') IS NOT NULL,to_regclass('authority_site') IS NOT NULL`).
		Scan(&r.Database, &exists, &applied)
	if err != nil {
		return r, err
	}
	if applied {
		var op, plan string
		var before, after []byte
		err := tx.QueryRowContext(ctx, `SELECT operation_id::text,plan_sha256,approval_sha256,before_counts,after_counts
            FROM authority_site WHERE version=$1 AND issuer=$2 AND tenant=$3`, authority.SchemaVersion, cfg.Issuer, cfg.Tenant).
			Scan(&op, &plan, &r.Approval, &before, &after)
		if err != nil {
			return r, err
		}
		expected, err := digest(cfg)
		if err != nil || expected != plan || op != cfg.Operation || approval != "" && r.Approval != approval {
			return r, errDenied
		}
		if json.Unmarshal(before, &r.Before) != nil || json.Unmarshal(after, &r.After) != nil {
			return r, errDenied
		}
		var count int
		err = tx.QueryRowContext(ctx, "SELECT count(*) FROM authority_bindings").Scan(&count)
		if err != nil || count != r.After["bindings"] {
			return r, errDenied
		}
		for _, b := range cfg.entries() {
			var match bool
			err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM authority_bindings WHERE account_id=$1 AND user_id=$2
                AND subject=$3 AND previous_issuer=$4 AND approved_role=$5)`, b.Account, b.User, b.Subject, b.OldIssuer, b.Role).Scan(&match)
			if err != nil || !match {
				return r, errDenied
			}
		}
		err = tx.QueryRowContext(ctx, "SELECT count(*) FROM authority_groups").Scan(&count)
		if err != nil || count != r.After["mappings"] {
			return r, errDenied
		}
		for _, g := range cfg.Groups {
			var match bool
			err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM authority_groups WHERE account_id=$1 AND label=$2 AND group_id=$3)`,
				g.Account, g.Label, g.Group).Scan(&match)
			if err != nil || !match {
				return r, errDenied
			}
		}
		r.Applied = true
		return r, nil
	}
	r.Inventory, r.Before, err = load(ctx, tx, exists)
	if err != nil {
		return r, err
	}
	r.validate()
	if len(r.Blockers) == 0 {
		r.Approval, err = digest(r)
	}
	return r, err
}

func identifier(s string) bool {
	return len(s) > 0 && len(s) <= 512 && strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

func canonical(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id != uuid.Nil && id.String() == s
}

func (r *review) validate() {
	cfg := r.Plan
	block := func(msg string) { r.Blockers = append(r.Blockers, msg) }
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!identifier(cfg.Issuer) || !identifier(cfg.Tenant) || !canonical(cfg.Operation) || cfg.Version != authority.SchemaVersion {
		block("version, operation, tenant or issuer is invalid")
	}
	if p := cfg.NewSite; p != nil {
		if !identifier(p.Account) || !identifier(p.User) || !canonical(p.Subject) ||
			len(cfg.Bindings)+len(cfg.Groups)+len(cfg.Deleted) > 0 {
			block("new site requires exactly one reviewed owner")
		}
		if !cfg.validInitialUsers() {
			block("invalid initial user or ICMP membership")
		}
		for _, n := range r.Before {
			if n > 0 {
				block("new site requires an empty database")
				break
			}
		}
		return
	}
	if len(cfg.InitialUsers) != 0 || len(cfg.ICMPMembers) != 0 {
		block("initial users and ICMP policy require an empty new site")
	}
	if len(r.Inventory["accounts"]) == 0 {
		block("no existing accounts; explicit newSite required")
	}
	bindings := make(map[string]binding)
	subjects := make(map[string]bool)
	for _, b := range cfg.Bindings {
		if !identifier(b.User) || !identifier(b.Account) || !identifier(b.OldIssuer) ||
			!canonical(b.Subject) || subjects[b.Subject] || bindings[b.User].User != "" {
			block("invalid or duplicate principal " + b.User)
		}
		subjects[b.Subject] = true
		bindings[b.User] = b
	}
	activeOwner := make(map[string]bool)
	live := make(map[string]bool)
	localAccounts := make(map[string]string)
	for _, raw := range r.Inventory["principals"] {
		var row struct {
			ID, Role string
			Account  string `json:"account_id"`
			Service  bool   `json:"is_service_user"`
			Pending  bool   `json:"pending_approval"`
			Blocked  bool
		}
		if json.Unmarshal(raw, &row) != nil {
			block("unreadable principal")
			continue
		}
		live[row.ID] = true
		localAccounts[row.ID] = row.Account
		if row.Service {
			continue
		}
		b, ok := bindings[row.ID]
		if !ok || b.Account != row.Account || row.Role != b.Role || types.StrRoleToUserRole(b.Role) == types.UserRoleUnknown {
			block("missing or mismatched binding for " + row.ID)
		} else if row.Role == "owner" && !row.Blocked && !row.Pending {
			activeOwner[row.Account] = true
		}
		delete(bindings, row.ID)
	}
	for _, raw := range r.Inventory["peers"] {
		var row struct {
			ID      string
			Account string `json:"account_id"`
			User    string `json:"user_id"`
		}
		if json.Unmarshal(raw, &row) != nil {
			block("unreadable peer")
			continue
		}
		if row.User != "" && localAccounts[row.User] != row.Account {
			block("missing or cross-account peer owner " + row.ID)
		}
	}
	for id := range bindings {
		block("deleted, service or unknown principal " + id)
	}
	for _, d := range cfg.Deleted {
		if !identifier(d.Account) || !identifier(d.OldIssuer) || !identifier(d.User) || live[d.User] {
			block("invalid tombstone " + d.User)
		}
		live[d.User] = true
	}
	groups := make(map[string]mapping)
	type name struct{ account, label string }
	labels := make(map[name]bool)
	seen := make(map[name]int)
	for _, g := range cfg.Groups {
		key := name{g.Account, g.Label}
		if groups[g.Group].Group != "" || labels[key] || !identifier(g.Group) || strings.TrimSpace(g.Label) == "" || g.Label == "All" {
			block("ambiguous group " + g.Group)
		}
		groups[g.Group] = g
		labels[key] = true
	}
	for _, raw := range r.Inventory["groups"] {
		var row struct {
			ID, Issued, Name string
			Account          string `json:"account_id"`
		}
		if json.Unmarshal(raw, &row) != nil {
			block("unreadable group")
			continue
		}
		key := name{row.Account, row.Name}
		seen[key]++
		if labels[key] && seen[key] > 1 {
			block("ambiguous group " + row.ID)
		}
		if row.Issued != "jwt" {
			continue
		}
		if g, ok := groups[row.ID]; !ok || g.Label != row.Name || g.Account != row.Account {
			block("unreviewed JWT group " + row.ID)
		}
		delete(groups, row.ID)
	}
	for id := range groups {
		block("missing or non-JWT group " + id)
	}
	for _, raw := range r.Inventory["accounts"] {
		var row struct {
			ID      string
			Enabled bool   `json:"settings_jwt_groups_enabled"`
			Claim   string `json:"settings_jwt_groups_claim_name"`
			Allow   string `json:"settings_jwt_allow_groups"`
		}
		if json.Unmarshal(raw, &row) != nil {
			block("unreadable account")
			continue
		}
		if !activeOwner[row.ID] {
			block("missing active owner for " + row.ID)
		}
		var allow []string
		if row.Allow != "" && json.Unmarshal([]byte(row.Allow), &allow) != nil ||
			row.Enabled && row.Claim != "groups" || !row.Enabled && len(allow) > 0 {
			block("invalid group settings for " + row.ID)
		}
		for _, label := range allow {
			if !labels[name{row.ID, label}] {
				block("unreviewed allowed group in " + row.ID)
			}
		}
	}
}

func (cfg configuration) entries() []binding {
	if cfg.NewSite != nil {
		rows := []binding{{principal: *cfg.NewSite, Role: "owner", OldIssuer: "new-site"}}
		for _, u := range cfg.InitialUsers {
			rows = append(rows, binding{principal: u, Role: string(types.UserRoleUser), OldIssuer: "new-site"})
		}
		return rows
	}
	return cfg.Bindings
}

// Users have no role selector. Only the designated owner is privileged.
// Network access must be explicitly approved separately from the bindings.
func (cfg configuration) validInitialUsers() bool {
	if cfg.NewSite == nil || len(cfg.InitialUsers) > 128 || len(cfg.ICMPMembers) == 1 {
		return false
	}
	users := map[string]bool{cfg.NewSite.User: true}
	subjects := map[string]bool{cfg.NewSite.Subject: true}
	for _, u := range cfg.InitialUsers {
		if u.Account != cfg.NewSite.Account || !identifier(u.User) || !canonical(u.Subject) || users[u.User] || subjects[u.Subject] {
			return false
		}
		users[u.User], subjects[u.Subject] = true, true
	}
	for _, id := range cfg.ICMPMembers {
		if !users[id] {
			return false
		}
		delete(users, id)
	}
	return true
}

func (cfg configuration) seed(tx *gorm.DB) error {
	p := *cfg.NewSite
	owner := types.NewOwnerUser(p.User, "", "")
	owner.AccountID = p.Account
	acc := types.Account{
		Id: p.Account, CreatedBy: p.User, CreatedAt: time.Now().UTC(), Network: types.NewNetwork(), UsersG: []types.User{*owner},
		Settings: &types.Settings{
			PeerLoginExpirationEnabled: true, PeerLoginExpiration: types.DefaultPeerLoginExpiration,
			PeerInactivityExpiration: types.DefaultPeerInactivityExpiration, GroupsPropagationEnabled: true,
			RegularUsersViewBlocked: true, RoutingPeerDNSResolutionEnabled: true, LazyConnectionEnabled: true,
			Extra: &types.ExtraSettings{UserApprovalRequired: true},
		},
		Onboarding: types.AccountOnboarding{AccountID: p.Account, OnboardingFlowPending: true},
	}
	if err := acc.AddAllGroup(true); err != nil {
		return err
	}
	for _, g := range acc.Groups {
		g.AccountID = p.Account
		acc.GroupsG = append(acc.GroupsG, g)
		acc.Settings.IPv6EnabledGroups = []string{g.ID}
	}
	for _, v := range cfg.InitialUsers {
		u := types.NewRegularUser(v.User, "", "")
		u.AccountID = p.Account
		acc.UsersG = append(acc.UsersG, *u)
	}
	if len(cfg.ICMPMembers) > 0 {
		cfg.addICMPGroup(&acc)
	}
	return tx.Create(&acc).Error
}

// Keep the diagnostic policy off the All group, including when the initial
// participant list happens to contain every user. Future users must opt in.
func (cfg configuration) addICMPGroup(acc *types.Account) {
	groupID, policyID := xid.New().String(), xid.New().String()
	const name = "Commissioned ICMP"
	acc.GroupsG = append(acc.GroupsG, &types.Group{ID: groupID, AccountID: acc.Id, Name: name, Issued: types.GroupIssuedAPI})
	for _, id := range cfg.ICMPMembers {
		for i := range acc.UsersG {
			if acc.UsersG[i].Id == id {
				acc.UsersG[i].AutoGroups = []string{groupID}
			}
		}
	}
	rule := &types.PolicyRule{ID: xid.New().String(), PolicyID: policyID, Name: name, Enabled: true, Sources: []string{groupID}, Destinations: []string{groupID}, Bidirectional: true, Protocol: types.PolicyRuleProtocolICMP, Action: types.PolicyTrafficActionAccept}
	acc.Policies = []*types.Policy{{ID: policyID, AccountID: acc.Id, Name: name, Enabled: true, Rules: []*types.PolicyRule{rule}}}
}

func (cfg configuration) apply(ctx context.Context, db *gorm.DB, r review) error {
	if cfg.NewSite != nil {
		if err := cfg.seed(db); err != nil {
			return err
		}
	}
	tx := db.Statement.ConnPool
	for _, b := range cfg.entries() {
		if _, err := tx.ExecContext(ctx, `INSERT INTO authority_bindings(subject,account_id,user_id,previous_issuer,approved_role)
            VALUES($1,$2,$3,$4,$5)`, b.Subject, b.Account, b.User, b.OldIssuer, b.Role); err != nil {
			return err
		}
	}
	for _, g := range cfg.Groups {
		if _, err := tx.ExecContext(ctx, `INSERT INTO authority_groups(account_id,label,group_id) VALUES($1,$2,$3)`, g.Account, g.Label, g.Group); err != nil {
			return err
		}
	}
	_, counts, err := load(ctx, tx, true)
	if err != nil {
		return err
	}
	counts["bindings"] = len(cfg.entries())
	counts["mappings"] = len(cfg.Groups)
	before, err := json.Marshal(r.Before)
	if err != nil {
		return err
	}
	after, err := json.Marshal(counts)
	if err != nil {
		return err
	}
	plan, err := digest(cfg)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO authority_site(version,operation_id,tenant,issuer,plan_sha256,
        approval_sha256,before_counts,after_counts) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		cfg.Version, cfg.Operation, cfg.Tenant, cfg.Issuer, plan, r.Approval, string(before), string(after))
	return err
}
