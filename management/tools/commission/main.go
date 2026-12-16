// main.go|management/tools/commission/main.go|rev 4.1.0
// Command commission creates one fresh, independently reviewed PostgreSQL site.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/accesslogs"
	nbdb "github.com/bitwisexornot/netbranch/management/internals/shared/db"
	"github.com/bitwisexornot/netbranch/management/server/activity"
	"github.com/bitwisexornot/netbranch/management/server/authority"
	d "github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/store"
	"github.com/bitwisexornot/netbranch/management/server/types"
	"github.com/rs/xid"
	"gorm.io/gorm"
)

type account struct {
	ID       string   `json:"id"`
	Owner    string   `json:"owner"`
	Users    []string `json:"users"`
	SSHUsers []string `json:"sshUsers"`
	VNCUsers []string `json:"vncUsers"`
	ICMP     bool     `json:"icmp"`
}
type config struct {
	Deployment string    `json:"deploymentFile"`
	DSN        string    `json:"dsnFile"`
	Events     string    `json:"eventDSNFile"`
	Access     string    `json:"accessLogDSNFile,omitempty"`
	Operation  string    `json:"operationID"`
	Expires    int64     `json:"expires"`
	Accounts   []account `json:"accounts"`
}
type review struct {
	Database   string `json:"database"`
	Events     string `json:"eventsDatabase"`
	Access     string `json:"accessLogDatabase,omitempty"`
	Deployment string `json:"deploymentSHA256"`
	Trust      string `json:"trustSHA256"`
	Schema     string `json:"schemaSHA256"`
	Input      config `json:"input"`
}
type signatures struct {
	Identity  string `json:"identity"`
	Network   string `json:"network"`
	Custodian string `json:"custodian"`
}

var validID = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}$")
var login = regexp.MustCompile("^[a-z_][a-z0-9_-]{0,31}$")

func (c config) valid() bool {
	if c.Events == "" || c.Events == c.DSN || c.Access != "" && (c.Access == c.DSN || c.Access == c.Events) || !d.ID(c.Operation) || len(c.Accounts) < 1 || len(c.Accounts) > 128 {
		return false
	}
	seen := map[string]bool{}
	for _, a := range c.Accounts {
		if !validID.MatchString(a.ID) || seen[a.ID] || len(a.Users) > 1024 {
			return false
		}
		seen[a.ID] = true
		for _, id := range append([]string{a.Owner}, a.Users...) {
			if !d.ID(id) || seen[id] {
				return false
			}
			seen[id] = true
		}
		for _, names := range [][]string{a.SSHUsers, a.VNCUsers} {
			approved := map[string]bool{}
			for _, n := range names {
				if !login.MatchString(n) || n == "root" || approved[n] {
					return false
				}
				approved[n] = true
			}
		}
	}
	return true
}

const databaseName = `SELECT current_database()||'/'||current_schema()||'/'||oid::text FROM pg_database WHERE datname=current_database()`

func databaseIdentity(ctx context.Context, path string) (string, error) {
	conn, err := d.Primary(ctx, path)
	if err != nil {
		return "", err
	}
	defer conn.Close(ctx)
	var id string
	err = conn.QueryRow(ctx, databaseName).Scan(&id)
	return id, err
}

// A lost acknowledgement can only recover the auxiliary schema for this
// exact approval. No pre-existing unowned table is adopted or rewritten.
func auxiliary(ctx context.Context, path, id, approval string, models ...any) error {
	secret, err := d.ReadSecret(path)
	if err != nil {
		return err
	}
	defer clear(secret)
	conn, err := nbdb.OpenPostgresWithoutPool(ctx, strings.TrimSpace(string(secret)))
	if err != nil {
		return d.ErrInvalid
	}
	defer conn.Close()
	return conn.DB(nil).WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var actual string
		if err := tx.Statement.ConnPool.QueryRowContext(ctx, databaseName).Scan(&actual); err != nil || actual != id {
			return d.ErrInvalid
		}
		var exists bool
		if err := tx.Statement.ConnPool.QueryRowContext(ctx, `SELECT to_regclass('netbranch_provisioned') IS NOT NULL`).Scan(&exists); err != nil {
			return d.ErrInvalid
		}
		if exists {
			var applied string
			if err := tx.Statement.ConnPool.QueryRowContext(ctx, `SELECT plan FROM netbranch_provisioned WHERE singleton`).Scan(&applied); err != nil || applied != approval {
				return d.ErrInvalid
			}
			for _, model := range models {
				if !tx.Migrator().HasTable(model) {
					return d.ErrInvalid
				}
			}
			return nil
		}
		if err := tx.Migrator().CreateTable(models...); err != nil {
			return err
		}
		if err := tx.Exec(`CREATE TABLE netbranch_provisioned(singleton boolean PRIMARY KEY CHECK(singleton),plan text NOT NULL)`).Error; err != nil {
			return err
		}
		return tx.Exec("INSERT INTO netbranch_provisioned VALUES(true,?)", approval).Error
	})
}

func main() {
	cfg := flag.String("config", "", "absolute commissioning policy path")
	trust := flag.String("trust", "", "independent reviewer public keys")
	signaturesPath := flag.String("signatures", "", "protected detached Ed25519 approvals")
	action := flag.String("action", "plan", "plan, apply or status")
	flag.Parse()
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Minute)
	defer stop()
	if err := run(ctx, *cfg, *trust, *signaturesPath, *action); err != nil {
		fmt.Fprintln(os.Stderr, "commissioning refused:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path, trustPath, sigPath, action string) error {
	raw, err := d.Read(path)
	var c config
	if err != nil || flag.NArg() != 0 || d.Decode(raw, &c) != nil || !c.valid() || action != "plan" && action != "apply" && action != "status" || (action == "apply") != (sigPath != "") {
		return d.ErrInvalid
	}
	p, err := d.Load(c.Deployment)
	if err != nil || p.Generation != 0 {
		return d.ErrInvalid
	}
	trust, trustHash, err := d.ReadTrust(trustPath)
	if err != nil || trust.Deployment != p.DeploymentID || trust.Organization != p.OrganizationID {
		return d.ErrInvalid
	}
	conn, err := d.Primary(ctx, c.DSN)
	if err != nil {
		return d.ErrInvalid
	}
	defer conn.Close(ctx)
	if _, err = conn.Exec(ctx, "SELECT pg_advisory_lock(5639154652056668225)"); err != nil {
		return errors.New("cannot obtain commissioning lock")
	}
	var id string
	var installed bool
	if err = conn.QueryRow(ctx, `SELECT current_database()||'/'||current_schema()||'/'||oid::text,to_regclass('authority_site') IS NOT NULL FROM pg_database WHERE datname=current_database()`).Scan(&id, &installed); err != nil {
		return d.ErrInvalid
	}
	events, err := databaseIdentity(ctx, c.Events)
	if err != nil || events == id {
		return d.ErrInvalid
	}
	var access string
	if c.Access != "" {
		access, err = databaseIdentity(ctx, c.Access)
		if err != nil || access == events || access == id {
			return d.ErrInvalid
		}
	}
	plan, err := json.Marshal(review{id, events, access, p.Digest, trustHash, d.SHA([]byte(authority.CommissionSchema())), c})
	if err != nil {
		return d.ErrInvalid
	}
	plan = append(plan, '\n')
	hash := d.SHA(plan)
	if action == "status" {
		var ok bool
		if !installed || conn.QueryRow(ctx, `SELECT EXISTS(SELECT FROM authority_deployment WHERE operation_id=$1 AND review_sha256=$2 AND config_digest=$3 AND trust_sha256=$4)`, c.Operation, hash, p.Digest, trustHash).Scan(&ok) != nil || !ok {
			return d.ErrInvalid
		}
		_, err = fmt.Fprintln(os.Stdout, hash)
		return err
	}
	if installed || c.Expires <= time.Now().Unix() || c.Expires > time.Now().Unix()+86400 {
		return d.ErrInvalid
	}
	var fresh bool
	if conn.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND c.relkind IN ('r','p','f','v','m'))`).Scan(&fresh) != nil || !fresh {
		return errors.New("fresh site required")
	}
	if action == "plan" {
		_, err = os.Stdout.Write(plan)
		return err
	}
	var pair signatures
	sig, err := d.Read(sigPath)
	if err != nil || d.Decode(sig, &pair) != nil ||
		!trust.Identity.Verify(append([]byte("netbranch/commission/identity\x00"), plan...), pair.Identity) ||
		!trust.Network.Verify(append([]byte("netbranch/commission/network\x00"), plan...), pair.Network) ||
		!trust.Custodian.Verify(append([]byte("netbranch/commission/custodian\x00"), plan...), pair.Custodian) {
		return errors.New("commissioning approvals refused")
	}
	secret, err := d.ReadSecret(c.DSN)
	if err != nil {
		return d.ErrInvalid
	}
	defer clear(secret)
	db, err := store.NewPostgresqlStore(ctx, strings.TrimSpace(string(secret)), nil, true)
	if err != nil {
		return errors.New("base schema unavailable")
	}
	defer db.Close(ctx)
	if err = auxiliary(ctx, c.Events, events, hash, &activity.Event{}, &activity.DeletedUser{}); err != nil {
		return errors.New("fresh activity schema required")
	}
	if c.Access != "" {
		if err = auxiliary(ctx, c.Access, access, hash, &accesslogs.AccessLogEntry{}); err != nil {
			return errors.New("fresh access schema required")
		}
	}
	err = db.GetDB().WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := store.CreateCommissionedTables(tx); err != nil {
			return err
		}
		if c.Access == "" {
			if err := tx.Migrator().CreateTable(&accesslogs.AccessLogEntry{}); err != nil {
				return err
			}
		}
		if err := tx.Exec("LOCK TABLE accounts,users,peers,groups IN SHARE ROW EXCLUSIVE MODE").Error; err != nil {
			return err
		}
		var fresh bool
		if tx.Statement.ConnPool.QueryRowContext(ctx, `SELECT current_database()||'/'||current_schema()||'/'||oid::text=$1 AND NOT EXISTS(SELECT FROM accounts)
 AND NOT EXISTS(SELECT FROM users) AND NOT EXISTS(SELECT FROM groups) AND NOT EXISTS(SELECT FROM peers) AND NOT pg_is_in_recovery()
 AND current_setting('fsync')='on' AND current_setting('synchronous_commit') IN ('on','remote_apply') FROM pg_database WHERE datname=current_database()`, id).Scan(&fresh) != nil || !fresh {
			return d.ErrInvalid
		}
		if err := authority.CreateSchema(ctx, tx); err != nil {
			return err
		}
		if err := tx.Exec(authority.CommissionSQL()).Error; err != nil {
			return err
		}
		for _, acct := range c.Accounts {
			if err := acct.seed(tx); err != nil {
				return err
			}
		}
		if err := tx.Exec(`INSERT INTO authority_site(version,operation_id,tenant,issuer,plan_sha256,approval_sha256,before_counts,after_counts,jwks_epoch,jwks_sha256)
 VALUES(2,?,?,?,?,?,'{}',jsonb_build_object('accounts',?::integer),?,?)`, c.Operation, p.Tenant, p.Issuer, hash, d.SHA(sig), len(c.Accounts), p.MinimumEpoch, p.MinimumKeyset).Error; err != nil {
			return err
		}
		if err := tx.Exec(`INSERT INTO authority_deployment(deployment_id,organization_id,config_digest,dashboard_stream,cli_stream,operation_id,predecessor_sha256,review_sha256,readback_sha256,trust_sha256)
 VALUES(?,?,?,?,?,?,?,?,?,?)`, p.DeploymentID, p.OrganizationID, p.Digest, p.DashboardStream, p.CLIStream, c.Operation, strings.Repeat("0", 64), hash, d.SHA(sig), trustHash).Error; err != nil {
			return err
		}
		audit := tx.Exec(`INSERT INTO authority_audit(action,principal_digest,operation_digest) SELECT 'deployment.commission',?,? WHERE clock_timestamp()<to_timestamp(?)`, trustHash, hash, c.Expires)
		if audit.Error != nil || audit.RowsAffected != 1 {
			return d.ErrInvalid
		}
		return nil
	}, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return errors.New("commissioning was not confirmed, inspect protected database log")
	}
	_, err = fmt.Fprintln(os.Stdout, hash)
	return err
}

func (a account) seed(db *gorm.DB) error {
	acc := types.Account{Id: a.ID, CreatedBy: a.Owner, CreatedAt: time.Now().UTC(), Network: types.NewNetwork(),
		Settings: &types.Settings{PeerLoginExpirationEnabled: true, PeerLoginExpiration: types.DefaultPeerLoginExpiration,
			PeerInactivityExpiration: types.DefaultPeerInactivityExpiration, GroupsPropagationEnabled: true,
			RegularUsersViewBlocked: true, RoutingPeerDNSResolutionEnabled: true, LazyConnectionEnabled: true,
			Extra: &types.ExtraSettings{UserApprovalRequired: true}},
		Onboarding: types.AccountOnboarding{AccountID: a.ID, OnboardingFlowPending: true}}
	if err := acc.AddAllGroup(true); err != nil {
		return err
	}
	var all string
	for id, g := range acc.Groups {
		all = id
		g.AccountID = a.ID
		acc.GroupsG = append(acc.GroupsG, g)
		acc.Settings.IPv6EnabledGroups = []string{id}
	}
	host := xid.New().String()
	acc.GroupsG = append(acc.GroupsG, &types.Group{ID: host, AccountID: a.ID, Name: "host-admin", Issued: "jwt"})
	for _, id := range append([]string{a.Owner}, a.Users...) {
		u := types.NewRegularUser(id, "", "")
		if id == a.Owner {
			u = types.NewOwnerUser(id, "", "")
		}
		u.AccountID = a.ID
		acc.UsersG = append(acc.UsersG, *u)
	}
	for proto, names := range map[types.PolicyRuleProtocolType][]string{types.PolicyRuleProtocolNetbranchSSH: a.SSHUsers, types.PolicyRuleProtocolNetbranchVNC: a.VNCUsers, types.PolicyRuleProtocolICMP: nil} {
		icmp := proto == types.PolicyRuleProtocolICMP
		if icmp && !a.ICMP || !icmp && len(names) == 0 {
			continue
		}
		id := xid.New().String()
		rule := &types.PolicyRule{ID: xid.New().String(), PolicyID: id, Name: string(proto), Enabled: true, Action: types.PolicyTrafficActionAccept,
			Protocol: proto, Destinations: []string{all}, Sources: []string{host}}
		if icmp {
			rule.Sources = []string{all}
			rule.Bidirectional = true
		} else {
			rule.AuthorizedGroups = map[string][]string{host: names}
		}
		acc.Policies = append(acc.Policies, &types.Policy{ID: id, AccountID: a.ID, Name: string(proto), Enabled: true, Rules: []*types.PolicyRule{rule}})
	}
	if err := db.Create(&acc).Error; err != nil {
		return err
	}
	for _, u := range acc.UsersG {
		if err := db.Exec(`INSERT INTO authority_bindings(subject,account_id,user_id,previous_issuer,approved_role) VALUES(?,?,?,'commission',?)`, u.Id, a.ID, u.Id, string(u.Role)).Error; err != nil {
			return err
		}
	}
	return db.Exec(`INSERT INTO authority_groups(account_id,label,group_id) VALUES(?,'host-admin',?)`, a.ID, host).Error
}
