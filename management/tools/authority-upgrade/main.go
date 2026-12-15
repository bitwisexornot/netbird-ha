// main.go|management/tools/authority-upgrade/main.go|rev 2.1.0

// Command authority-upgrade installs the feed generation on a frozen primary.
// It never connects to a third party database. Use external independent signers.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/netbirdio/netbird/management/server/authority"
	d "github.com/netbirdio/netbird/management/server/deployment"
	"os"

	"time"
)

type settings struct {
	DSNFile         string `json:"dsnFile"`
	DeploymentFile  string `json:"deploymentFile"`
	OperationID     string `json:"operationID"`
	PrincipalReport string `json:"principalReport"`
	ReadbackFile    string `json:"readbackFile"`
	Mapping         string `json:"mappingSHA256"`
	Permissions     string `json:"permissionsSHA256"`
	Backup          string `json:"backupSHA256"`
	Expires         int64  `json:"expires"`
}
type signaturePair struct {
	Identity string `json:"identity"`
	Network  string `json:"network"`
}
type transition struct {
	Version       int    `json:"version"`
	OperationID   string `json:"operationID"`
	Database      string `json:"database"`
	Deployment    string `json:"deploymentSHA256"`
	Trust         string `json:"trustSHA256"`
	Previous      string `json:"previousApproval"`
	Inventory     string `json:"inventorySHA256"`
	Readback      string `json:"readbackSHA256"`
	Backup        string `json:"backupSHA256"`
	Schema        string `json:"schemaSHA256"`
	CurrentBackup string `json:"currentBackupSHA256,omitempty"`
	Expires       int64  `json:"expires"`
}

// Both approval windows must still be open at the final writer checks.
// Only a successor review adds a new backup commitment to the signed plan.
func (t *transition) bindApproval(archived d.Archived, now time.Time) error {
	expires := min(t.Expires, archived.Expires)
	if expires <= now.Unix() || !d.ValidHash(archived.CurrentBackup) || archived.Plan == "" && t.Backup != archived.CurrentBackup {
		return d.ErrInvalid
	}
	t.Expires = expires
	if archived.Plan != "" {
		t.CurrentBackup = archived.CurrentBackup
	}
	return nil
}
func main() { os.Exit(execute()) }
func execute() int {
	config := flag.String("config", "", "protected upgrade configuration")
	trust := flag.String("trust", "", "independently installed reviewer profile")
	signatures := flag.String("signatures", "", "two detached signatures for apply")
	action := flag.String("action", "plan", "inventory, plan, apply or status")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if flag.NArg() != 0 || run(ctx, *config, *trust, *signatures, *action) != nil {
		fmt.Fprintln(os.Stderr, "authority upgrade refused or unconfirmed, keep admissions closed and inspect status")
		return 1
	}
	return 0
}
func run(ctx context.Context, path, trustPath, sigPath, action string) error {
	var cfg settings
	raw, err := d.Read(path)
	if err != nil || d.Decode(raw, &cfg) != nil || !d.ID(cfg.OperationID) || !d.ValidHash(cfg.Mapping) || !d.ValidHash(cfg.Permissions) || !d.ValidHash(cfg.Backup) ||
		action != "inventory" && action != "plan" && action != "apply" && action != "status" || (action == "apply") != (sigPath != "") {
		return d.ErrInvalid
	}
	p, err := d.Load(cfg.DeploymentFile)
	if err != nil {
		return err
	}
	trust, trustHash, err := d.ReadTrust(trustPath)
	if err != nil || p.DeploymentID != trust.Deployment || p.OrganizationID != trust.Organization {
		return d.ErrInvalid
	}
	conn, err := d.Primary(ctx, cfg.DSNFile)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	mode := pgx.ReadOnly
	if action == "apply" {
		mode = pgx.ReadWrite
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable, AccessMode: mode})
	if err != nil {
		return err
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			fmt.Fprintln(os.Stderr, "transaction cleanup unconfirmed")
		}
	}()
	var installed bool
	if err = tx.QueryRow(ctx, "SELECT to_regclass('authority_deployment') IS NOT NULL").Scan(&installed); err != nil {
		return err
	}
	if action == "status" {
		if !installed {
			return errors.New("upgrade not recorded")
		}
		var receipt string
		err = tx.QueryRow(ctx, `SELECT review_sha256 FROM authority_deployment WHERE id AND operation_id=$1 AND config_digest=$2 AND trust_sha256=$3`, cfg.OperationID, p.Digest, trustHash).Scan(&receipt)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, receipt)
		return err
	}
	if installed || p.Generation != 0 || cfg.Expires <= time.Now().Unix() || cfg.Expires > time.Now().Unix()+86400 {
		return d.ErrInvalid
	}
	if action == "apply" {
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(5639154652056668225);
    LOCK TABLE authority_site,authority_bindings,authority_groups,authority_receipts,authority_leases,accounts,users,peers,groups IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, "SET LOCAL TIME ZONE 'UTC'"); err != nil {
		return err
	}
	if p.EndpointPolicy == 1 {
		if action == "apply" {
			if _, err = tx.Exec(ctx, "LOCK TABLE authority_endpoint_current IN SHARE ROW EXCLUSIVE MODE"); err != nil {
				return d.ErrInvalid
			}
		}
		if !d.EndpointProjectionReady(ctx, tx) {
			return d.ErrInvalid
		}
	}
	var operation, approved, target, dbid, inventory string
	err = tx.QueryRow(ctx, `SELECT s.operation_id::text,s.approval_sha256,s.plan_sha256,current_database()||'/'||current_schema()||'/'||(SELECT oid::text FROM pg_database WHERE datname=current_database()),
   encode(sha256(convert_to(jsonb_build_array(to_jsonb(s),
    (SELECT jsonb_agg(to_jsonb(b) ORDER BY subject) FROM authority_bindings b),
    (SELECT jsonb_agg(to_jsonb(g) ORDER BY group_id) FROM authority_groups g),
    (SELECT jsonb_agg(jsonb_build_array(id,account_id,role,blocked,pending_approval,is_service_user) ORDER BY id) FROM users),
    (SELECT jsonb_agg(jsonb_build_array(id,user_id,account_id) ORDER BY id) FROM peers),
    (SELECT jsonb_agg(to_jsonb(l) ORDER BY peer_key) FROM authority_leases l))::text,'UTF8')),'hex')
 FROM authority_site s WHERE singleton AND version=1 AND tenant=$1 AND issuer=$2
 AND NOT pg_is_in_recovery() AND current_setting('fsync')='on' AND current_setting('synchronous_commit') IN ('on','remote_apply')
 AND NOT EXISTS(SELECT FROM authority_receipts WHERE outcome='pending')
 AND NOT EXISTS(SELECT FROM accounts a WHERE NOT EXISTS(SELECT FROM users u JOIN authority_bindings b ON b.user_id=u.id AND b.account_id=a.id
 WHERE u.account_id=a.id AND u.role='owner' AND NOT u.blocked AND NOT u.is_service_user AND NOT u.pending_approval AND NOT b.disabled))`, p.Tenant, p.Issuer).Scan(&operation, &approved, &target, &dbid, &inventory)
	if err != nil || operation == cfg.OperationID || !d.ValidHash(approved) || !d.ValidHash(target) {
		return d.ErrInvalid
	}
	report, err := d.ReadReport(cfg.PrincipalReport)
	if err != nil {
		return err
	}
	var prior struct {
		Database string          `json:"database"`
		Approval string          `json:"approvalSHA256"`
		Applied  bool            `json:"applied"`
		Blockers []string        `json:"blockers"`
		Plan     json.RawMessage `json:"plan"`
	}
	if json.Unmarshal(report, &prior) != nil || prior.Database != dbid || prior.Applied || len(prior.Blockers) != 0 || prior.Approval != approved || d.SHA(prior.Plan) != target {
		return d.ErrInvalid
	}
	token := []byte(`"approvalSHA256":"` + approved + `"`)
	if bytes.Count(report, token) != 1 || d.SHA(bytes.Replace(bytes.TrimSuffix(report, []byte("\n")), token, []byte(`"approvalSHA256":""`), 1)) != approved {
		return d.ErrInvalid
	}
	purpose := "principal-existing"
	var principal map[string]json.RawMessage
	if json.Unmarshal(prior.Plan, &principal) != nil {
		return d.ErrInvalid
	}
	if len(principal["newSite"]) != 0 {
		purpose = "principal-new"
	}
	var archived d.Archived
	scope := d.Scope{Original: &archived, Inventory: inventory, Operation: operation, Purpose: purpose, Tenant: p.Tenant, Issuer: p.Issuer, Source: d.SHA(report), Target: target, Mapping: cfg.Mapping, Permissions: cfg.Permissions, Backup: cfg.Backup}
	if action == "inventory" {
		// This read-only export remains usable before successor signatures exist.
		var b d.RenewalBundle
		v, e := d.Read(cfg.ReadbackFile)
		if e != nil || d.Decode(v, &b) != nil || b.Version != 2 || !d.ValidHash(b.CurrentBackup) {
			return d.ErrInvalid
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"inventorySHA256": inventory, "reviewInventorySHA256": d.RenewalInventory(scope, b.CurrentBackup), "originalOperationID": operation})
	}
	var packet, planSHA string
	receipt, err := d.VerifyFiles(ctx, trust, scope, cfg.ReadbackFile, report, func(c context.Context, raw string) (string, error) {
		var digest string
		e := tx.QueryRow(c, d.PacketSQL, raw).Scan(&digest)
		packet = digest
		planSHA = d.SHA([]byte(raw))
		return digest, e
	})
	if err != nil {
		return err
	}
	// The historical plan binds the original backup. A successor separately
	// commits the currently held backup and may expire before this upgrade.
	t := transition{Version: 2, OperationID: cfg.OperationID, Database: dbid, Deployment: p.Digest, Trust: trustHash, Previous: approved, Inventory: inventory, Readback: receipt, Backup: cfg.Backup, Schema: d.SHA([]byte(authority.UpgradeSQL())), Expires: cfg.Expires}
	if err := t.bindApproval(archived, time.Now()); err != nil {
		return err
	}
	review, err := json.Marshal(t)
	if err != nil {
		return err
	}
	review = append(review, '\n')
	if action == "plan" {
		_, err = os.Stdout.Write(review)
		return err
	}
	signatures, err := d.Read(sigPath)
	if err != nil {
		return err
	}
	var pair signaturePair
	if d.Decode(signatures, &pair) != nil || !trust.Identity.Verify(append([]byte("netbird-ha/upgrade/identity/v2\x00"), review...), pair.Identity) ||
		!trust.Network.Verify(append([]byte("netbird-ha/upgrade/network/v2\x00"), review...), pair.Network) {
		return d.ErrInvalid
	}
	if _, err = tx.Exec(ctx, d.EvidenceDDL); err != nil {
		return err
	}
	proof := d.Evidence{Operation: operation, Purpose: purpose, Trust: trustHash, Receipt: receipt, Report: d.SHA(report), Packet: packet, Plan: planSHA, Mapping: cfg.Mapping, Permissions: cfg.Permissions}
	if archived.Plan != "" {
		proof.Receipt, proof.Packet, proof.Plan = archived.Receipt, archived.Packet, archived.Plan
	}
	if _, err = tx.Exec(ctx, d.EvidenceInsert+" ON CONFLICT (operation_id) DO NOTHING", proof.Args()...); err != nil {
		return err
	}
	var same bool
	if archived.Plan != "" {
		if _, err = tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS authority_renewals(operation_id uuid PRIMARY KEY, original_operation uuid NOT NULL REFERENCES authority_approvals(operation_id), original_receipt text NOT NULL, new_receipt text NOT NULL UNIQUE,new_packet text NOT NULL,new_plan text NOT NULL, inventory text NOT NULL,original_backup text NOT NULL,current_backup text NOT NULL,accepted_expires bigint NOT NULL,applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO authority_renewals(operation_id,original_operation,original_receipt,new_receipt,new_packet,new_plan,inventory,original_backup,current_backup,accepted_expires) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, cfg.OperationID, operation, archived.Receipt, receipt, packet, planSHA, inventory, cfg.Backup, t.CurrentBackup, t.Expires); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `REVOKE ALL ON authority_renewals FROM PUBLIC`); err != nil {
			return err
		}
	}
	if tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM authority_approvals WHERE operation_id=$1 AND purpose=$2 AND trust_sha256=$3 AND receipt_sha256=$4 AND report_sha256=$5 AND packet_sha256=$6 AND plan_sha256=$7 AND mapping_sha256=$8 AND permissions_sha256=$9)`, proof.Args()...).Scan(&same) != nil || !same {
		return d.ErrInvalid
	}
	if _, err = tx.Exec(ctx, authority.UpgradeSQL()); err != nil {
		return err
	}
	if archived.Plan != "" {
		if _, err = tx.Exec(ctx, `CREATE TRIGGER authority_renewals_immutable BEFORE UPDATE OR DELETE ON authority_renewals FOR EACH ROW EXECUTE FUNCTION authority_immutable_row()`); err != nil {
			return err
		}
	}
	result, err := tx.Exec(ctx, `INSERT INTO authority_deployment(deployment_id,organization_id,config_digest,dashboard_stream,cli_stream,operation_id,predecessor_sha256,review_sha256,readback_sha256,trust_sha256)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10 WHERE clock_timestamp()<to_timestamp($11)`, p.DeploymentID, p.OrganizationID, p.Digest, p.DashboardStream, p.CLIStream, cfg.OperationID, approved, d.SHA(review), receipt, trustHash, t.Expires)
	if err != nil || result.RowsAffected() != 1 {
		return d.ErrInvalid
	}
	result, err = tx.Exec(ctx, `INSERT INTO authority_audit(action,principal_digest,operation_digest) SELECT 'deployment.upgrade',$1,$2 WHERE clock_timestamp()<to_timestamp($3)`, trustHash, d.SHA(review), t.Expires)
	if err != nil || result.RowsAffected() != 1 || time.Now().Unix() >= t.Expires {
		return d.ErrInvalid
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, d.SHA(review))
	return err
}
