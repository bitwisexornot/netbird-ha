// main.go|management/tools/authority-maintain/main.go|rev 2.0.0

// Command authority-maintain performs frozen, reviewed binding changes.
// All server writers must be drained before planning. There is no online
// administrator endpoint with this capability.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	d "github.com/bitwisexornot/netbranch/management/server/deployment"
)

type change struct {
	Version    int    `json:"version"`
	Deployment string `json:"deploymentID"`
	Operation  string `json:"operationID"`
	Purpose    string `json:"purpose"`
	Actor      string `json:"actor"`
	Account    string `json:"accountID"`
	User       string `json:"userID"`
	Subject    string `json:"subject"`
	Role       string `json:"role"`
	Successor  string `json:"successor,omitempty"`
	Pending    string `json:"pending,omitempty"`
	Reason     string `json:"reasonSHA256"`
	Expires    int64  `json:"expires"`
}
type plan struct {
	Change      change `json:"change"`
	Site        string `json:"siteSHA256"`
	Predecessor string `json:"predecessor"`
	State       string `json:"inventorySHA256"`
	Trust       string `json:"trustSHA256"`
}
type approvals struct {
	Identity string `json:"identity"`
	Network  string `json:"network"`
}

func main() { os.Exit(execute()) }
func execute() int {
	action := flag.String("action", "plan", "plan, status, export or apply")
	dsn := flag.String("dsn-file", "", "protected primary connection file")
	trust := flag.String("trust", "", "installed reviewer profile")
	file := flag.String("change", "", "protected change request")
	signatures := flag.String("signatures", "", "review approvals, only on apply")
	after := flag.Int64("after", 0, "export records after this sequence")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if os.Geteuid() != 0 || flag.NArg() != 0 || run(ctx, *action, *dsn, *trust, *file, *signatures, *after) != nil {
		fmt.Fprintln(os.Stderr, "operation refused or unconfirmed, inspect status before retrying")
		return 1
	}
	return 0
}

const inspect = `SELECT d.config_digest,coalesce((SELECT change_digest FROM authority_maintenance ORDER BY ordinal DESC LIMIT 1),d.review_sha256),
 encode(sha256(convert_to(jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(b) ORDER BY subject) FROM authority_bindings b WHERE account_id=$3),
 (SELECT jsonb_agg(jsonb_build_array(id,role,blocked,pending_approval,is_service_user) ORDER BY id) FROM users WHERE account_id=$3),
 (SELECT jsonb_agg(to_jsonb(l) ORDER BY peer_key) FROM authority_leases l WHERE account_id=$3),
 (SELECT jsonb_agg(jsonb_build_array(operation_id,outcome,deadline) ORDER BY operation_id) FROM authority_receipts WHERE subject=$4)
 )::text,'UTF8')),'hex')
 FROM authority_deployment d JOIN authority_site s ON s.singleton
 WHERE d.id AND d.active AND d.deployment_id=$1 AND d.trust_sha256=$2 AND s.version=2
 AND d.operation_id<>$5 AND s.operation_id<>$5 AND NOT EXISTS(SELECT FROM authority_approvals WHERE operation_id=$5)
 AND EXISTS(SELECT FROM accounts WHERE id=$3)`

func run(ctx context.Context, action, dsn, trustFile, path, sigs string, after int64) error {
	if (action == "apply") != (sigs != "") || after < 0 || action != "export" && after != 0 {
		return d.ErrInvalid
	}
	c, err := d.Primary(ctx, dsn)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	mode := pgx.ReadOnly
	if action == "apply" {
		mode = pgx.ReadWrite
	}
	tx, err := c.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable, AccessMode: mode})
	if err != nil {
		return err
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			fmt.Fprintln(os.Stderr, "transaction cleanup unconfirmed")
		}
	}()
	if action == "export" && path == "" && trustFile == "" {
		return export(ctx, tx, after)
	}
	var op change
	raw, err := d.Read(path)
	trust, digest, e := d.ReadTrust(trustFile)
	if err != nil || e != nil || d.Decode(raw, &op) != nil || op.Version != 2 || op.Deployment != trust.Deployment ||
		!d.ID(op.Actor) || op.Actor == trust.Identity.Operator || op.Actor == trust.Network.Operator || op.Actor == trust.Custodian.Operator ||
		!d.ID(op.Operation) || !d.ID(op.Subject) || op.Account == "" || op.User == "" || !d.ValidHash(op.Reason) ||
		(op.Purpose == "transfer") != (op.Successor != "") || (op.Purpose == "abandon") != (op.Pending != "") {
		return d.ErrInvalid
	}
	if action == "status" {
		var hash string
		if err := tx.QueryRow(ctx, `SELECT m.change_digest FROM authority_maintenance m,authority_deployment d WHERE m.operation_id=$1 AND d.trust_sha256=$2 AND m.request_digest=$3`, op.Operation, digest, d.SHA(raw)).Scan(&hash); err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, hash)
		return err
	}
	if action != "apply" && action != "plan" || op.Expires <= time.Now().Unix() || op.Expires > time.Now().Unix()+86400 {
		return d.ErrInvalid
	}
	if mode == pgx.ReadWrite {
		if _, err = tx.Exec(ctx, `LOCK TABLE authority_deployment,authority_maintenance,accounts,users,authority_bindings,authority_leases,authority_receipts,peers IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
	}
	p := plan{Change: op, Trust: digest}
	if err = tx.QueryRow(ctx, inspect, op.Deployment, digest, op.Account, op.Subject, op.Operation).Scan(&p.Site, &p.Predecessor, &p.State); err != nil {
		return err
	}
	if !d.ValidHash(p.Predecessor) || !d.ValidHash(p.Site) {
		return d.ErrInvalid
	}
	var valid bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM users u WHERE id=$1 AND account_id=$2 AND role=$3 AND NOT is_service_user AND NOT pending_approval
 AND CASE WHEN $5='append' THEN NOT u.blocked AND NOT EXISTS(SELECT FROM authority_bindings WHERE user_id=u.id OR subject=$4)
 AND NOT EXISTS(SELECT FROM authority_tombstones WHERE subject=$4)
 ELSE EXISTS(SELECT FROM authority_bindings WHERE user_id=u.id AND account_id=u.account_id AND subject=$4 AND approved_role=$3) END)`, op.User, op.Account, op.Role, op.Subject, op.Purpose).Scan(&valid); err != nil || !valid {
		return d.ErrInvalid
	}
	switch op.Purpose {
	case "append":
		if op.Role != "user" {
			return d.ErrInvalid
		}
	case "disable", "tombstone":
		if op.Role == "owner" {
			return d.ErrInvalid
		}
	case "transfer":
		if !d.ID(op.Successor) || op.Successor == op.Subject || op.Role != "owner" {
			return d.ErrInvalid
		}
	case "abandon":
		if !d.ID(op.Pending) {
			return d.ErrInvalid
		}
	default:
		return d.ErrInvalid
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if action == "plan" {
		_, err = os.Stdout.Write(data)
		return err
	}
	var a approvals
	proof, err := d.Read(sigs)
	if err != nil || d.Decode(proof, &a) != nil ||
		!trust.Identity.Verify(append([]byte("netbranch/maintenance/identity/v2\x00"), data...), a.Identity) ||
		!trust.Network.Verify(append([]byte("netbranch/maintenance/network/v2\x00"), data...), a.Network) {
		return d.ErrInvalid
	}
	if err = apply(ctx, tx, op); err != nil {
		return err
	}
	var available bool
	if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM users u JOIN authority_bindings b ON b.account_id=u.account_id AND b.user_id=u.id
 WHERE u.account_id=$1 AND u.role='owner' AND b.approved_role=u.role AND NOT (u.blocked OR u.pending_approval OR u.is_service_user OR b.disabled OR b.conflicted))`, op.Account).Scan(&available); e != nil || !available {
		return d.ErrInvalid
	}
	r, err := tx.Exec(ctx, `INSERT INTO authority_maintenance(operation_id,predecessor,change_digest,purpose,request_digest,approval_digest)
 SELECT $1,$2,$3,$4,$5,$6 WHERE clock_timestamp()<to_timestamp($7::bigint)`, op.Operation, p.Predecessor, d.SHA(data), op.Purpose, d.SHA(raw), d.SHA(proof), op.Expires)
	if err != nil || r.RowsAffected() != 1 {
		return d.ErrInvalid
	}
	if _, err = tx.Exec(ctx, `INSERT INTO authority_audit(action,principal_digest,operation_digest) VALUES($1,$2,$3)`, "binding."+op.Purpose, d.SHA([]byte("principal/"+op.Subject)), d.SHA(data)); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, d.SHA(data))
	return err
}

func apply(ctx context.Context, tx pgx.Tx, op change) error {
	one := func(sql string, args ...any) error {
		r, err := tx.Exec(ctx, sql, args...)
		if err != nil || r.RowsAffected() != 1 {
			return d.ErrInvalid
		}
		return nil
	}
	switch op.Purpose {
	case "append":
		return one(`INSERT INTO authority_bindings(subject,account_id,user_id,previous_issuer,approved_role,fenced_at)
 VALUES($1,$2,$3,'offline',$4,floor(extract(epoch FROM clock_timestamp()))::bigint)`, op.Subject, op.Account, op.User, op.Role)
	case "transfer":
		var next string
		if tx.QueryRow(ctx, `SELECT u.id FROM users u JOIN authority_bindings b ON u.id=b.user_id AND u.account_id=b.account_id
 WHERE b.account_id=$1 AND b.subject=$2 AND NOT (b.disabled OR b.conflicted OR u.blocked OR u.is_service_user OR u.pending_approval)
 AND b.approved_role=u.role AND u.role IN ('admin','user') AND EXISTS(SELECT FROM authority_bindings WHERE subject=$3 AND NOT disabled)`, op.Account, op.Successor, op.Subject).Scan(&next) != nil {
			return d.ErrInvalid
		}
		for _, row := range [][2]string{{op.User, "admin"}, {next, "owner"}} {
			if one(`UPDATE users SET role=$2 WHERE id=$1`, row[0], row[1]) != nil || one(`UPDATE authority_bindings SET approved_role=$2 WHERE user_id=$1`, row[0], row[1]) != nil {
				return d.ErrInvalid
			}
		}
		return nil
	case "disable", "tombstone":
		if one(`UPDATE authority_bindings SET disabled=true WHERE subject=$1 AND (NOT disabled OR $2='tombstone')`, op.Subject, op.Purpose) != nil {
			return d.ErrInvalid
		}
		if op.Purpose == "tombstone" {
			return one(`INSERT INTO authority_tombstones(subject,operation_id) VALUES($1,$2)`, op.Subject, op.Operation)
		}
		return nil
	case "abandon":
		return one(`UPDATE authority_receipts r SET outcome='withdrawn',resolved_at=clock_timestamp()
 WHERE operation_id=$1 AND subject=$2 AND outcome='pending' AND deadline<clock_timestamp()
 AND NOT EXISTS(SELECT FROM peers p WHERE p.key=r.peer_key)`, op.Pending, op.Subject)
	}
	return d.ErrInvalid
}

// Export emits pseudonymous local facts. Retain the originals. An operator
// must persist and independently anchor the segment before moving a cursor.
func export(ctx context.Context, tx pgx.Tx, after int64) error {
	if _, err := tx.Exec(ctx, "SET LOCAL TIME ZONE 'UTC'"); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT sequence,json_build_object('sequence',sequence,'event',event_id,'action',action,
 'principal',principal_digest,'operation',operation_digest,'recorded',recorded_at)::text
 FROM authority_audit WHERE sequence>$1 ORDER BY sequence LIMIT 512`, after)
	if err != nil {
		return err
	}
	defer rows.Close()
	var page []json.RawMessage
	for rows.Next() {
		var seq int64
		var raw string
		if rows.Scan(&seq, &raw) != nil || seq != after+1 {
			return errors.New("audit gap")
		}
		page = append(page, json.RawMessage(raw))
		after = seq
	}
	if rows.Err() != nil {
		return rows.Err()
	}
	return json.NewEncoder(os.Stdout).Encode(page)
}
