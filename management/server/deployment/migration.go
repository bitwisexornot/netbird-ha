// migration.go|management/server/deployment/migration.go|rev 2.0.0

package deployment

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// ReviewFile locates the countersigned readback without modifying the
// original configuration, dry-run bytes, or the HA fingerprint.
type ReviewFile struct {
	Operation   string `json:"operationID"`
	Mapping     string `json:"mappingSHA256"`
	Permissions string `json:"permissionsSHA256"`
	Backup      string `json:"backupSHA256"`
	Readback    string `json:"readbackFile"`
}

type Evidence struct {
	Trust, Receipt, Report, Packet, Plan, Mapping, Permissions, Operation, Purpose string
}

func CheckMigration(ctx context.Context, trustPath, path string, scope Scope, report []byte, hash PacketHash) (Evidence, error) {
	var cfg ReviewFile
	b, err := Read(path)
	trust, digest, e := ReadTrust(trustPath)
	if e != nil || err != nil || Decode(b, &cfg) != nil || !ID(cfg.Operation) || scope.Operation != "" && cfg.Operation != scope.Operation {
		return Evidence{}, ErrInvalid
	}
	if scope.Mapping != "" && scope.Mapping != cfg.Mapping || scope.Permissions != "" && scope.Permissions != cfg.Permissions {
		return Evidence{}, ErrInvalid
	}
	scope.Operation = cfg.Operation
	scope.Mapping = cfg.Mapping
	scope.Permissions = cfg.Permissions
	scope.Backup = cfg.Backup
	var packet, plan string
	r, e := VerifyFiles(ctx, trust, scope, cfg.Readback, report, func(ctx context.Context, raw string) (string, error) {
		var err error
		plan = SHA([]byte(raw))
		packet, err = hash(ctx, raw)
		return packet, err
	})
	if e != nil {
		return Evidence{}, e
	}
	return Evidence{digest, r, SHA(report), packet, plan, cfg.Mapping, cfg.Permissions, cfg.Operation, scope.Purpose}, nil
}

const EvidenceDDL = `CREATE TABLE IF NOT EXISTS authority_approvals(
 operation_id uuid PRIMARY KEY, purpose text NOT NULL, trust_sha256 text NOT NULL,
 receipt_sha256 text UNIQUE NOT NULL, report_sha256 text UNIQUE NOT NULL,packet_sha256 text UNIQUE NOT NULL,
 plan_sha256 text NOT NULL,mapping_sha256 text NOT NULL,permissions_sha256 text NOT NULL,
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`
const EvidenceInsert = `INSERT INTO authority_approvals(operation_id,purpose,trust_sha256,receipt_sha256,report_sha256,packet_sha256,plan_sha256,mapping_sha256,permissions_sha256)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`

func (e Evidence) Args() []any {
	return []any{e.Operation, e.Purpose, e.Trust, e.Receipt, e.Report, e.Packet, e.Plan, e.Mapping, e.Permissions}
}

// Primary requires an explicit local socket or a verified remote TLS server.
// Reject implicit downgrade candidates in multi-host DSNs.
func Primary(ctx context.Context, path string) (*pgx.Conn, error) {
	b, err := Read(path)
	if err != nil {
		return nil, err
	}
	cfg, err := pgx.ParseConfig(strings.TrimSpace(string(b)))
	if err != nil || cfg.Database == "" || cfg.User == "" || len(cfg.Fallbacks) > 0 || !strings.HasPrefix(cfg.Host, "/") && (cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName == "") {
		return nil, ErrInvalid
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("primary unavailable")
	}
	var ready bool
	if c.QueryRow(ctx, `SELECT NOT pg_is_in_recovery() AND current_setting('fsync')='on'
 AND current_setting('synchronous_commit') IN ('on','remote_apply')`).Scan(&ready) != nil || !ready {
		c.Close(ctx)
		return nil, ErrInvalid
	}
	return c, nil
}
