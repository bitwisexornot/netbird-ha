// identity_cutover.go|management/internals/server/identity_cutover.go|rev 1.0.0

package server

import (
	"context"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/authority"
	"github.com/redis/go-redis/v9"
)

// IdentityCutover changes only the fingerprint, never the deployment ID, key
// material or Redis marker. Both hosts must first compute the same plan while
// the old deployment is isolated. No startup path calls this function.
func IdentityCutover(parent context.Context, cfg *nbconfig.Config, apply bool, approval, peerApproval string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	ha, err := nbconfig.LoadManagementHA(cfg.ManagementHAConfigFile)
	if err != nil {
		return "", err
	}
	inputs, err := readManagementHAInputs(ha)
	if err != nil {
		return "", err
	}
	target, err := managementHAFingerprint(cfg, ha, inputs)
	if err != nil {
		return "", err
	}
	opts, err := redis.ParseURL(inputs.redisURL)
	if err != nil || opts.Network != "tcp" {
		return "", errors.New("invalid Redis profile")
	}
	marker := (&managementHAState{cluster: ha.ClusterID}).keyPrefix("deployment") + "authority"
	cache := openManagementHARedis(opts, marker, new(atomic.Pointer[string]))
	defer cache.Close()
	db, err := pgx.Connect(ctx, inputs.primaryDSN)
	if err != nil {
		return "", errors.New("cannot open Management primary")
	}
	defer db.Close(ctx)
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", managementHABootstrapLock); err != nil {
		return "", err
	}
	var current, id, plan string
	err = tx.QueryRow(ctx, `SELECT h.fingerprint,h.authority_id,s.approval_sha256
 FROM netbird_management_ha_deployment h CROSS JOIN authority_site s
 WHERE h.singleton AND h.initialized AND h.cluster_id=$1 AND s.singleton
 AND s.tenant=$2 AND s.issuer=$3 AND s.version=$4 FOR UPDATE`, ha.ClusterID, cfg.Identity.Tenant, cfg.Identity.Issuer, authority.SchemaVersion).Scan(&current, &id, &plan)
	if err != nil || id == "" || plan == "" {
		return "", errors.New("no matching initialized deployment and approved site")
	}
	raw, err := hex.DecodeString(current)
	if err != nil || len(raw) != 32 {
		return "", errors.New("invalid previous fingerprint")
	}
	value, err := cache.Get(ctx, marker).Result()
	if err != nil || value != id {
		return "", errors.New("Redis deployment marker mismatch")
	}
	var recorded bool
	if err = tx.QueryRow(ctx, "SELECT to_regclass('authority_transition') IS NOT NULL").Scan(&recorded); err != nil {
		return "", err
	}
	if recorded {
		var receipt string
		err = tx.QueryRow(ctx, `SELECT approval FROM authority_transition WHERE singleton AND target=$1 AND plan=$2`, target, plan).Scan(&receipt)
		if err != nil || current != target || apply && (approval != receipt || peerApproval != receipt) {
			return "", errors.New("existing transition differs")
		}
		return receipt, nil
	}
	if current == target {
		return "", errors.New("deployment already uses this identity profile")
	}
	review := digest("identity-cutover-v1", ha.ClusterID, id, current, target, plan, endpointFingerprint(opts))
	if !apply {
		return review, nil
	}
	if approval != review || peerApproval != review {
		return "", errors.New("both plan approvals required")
	}
	if _, err = tx.Exec(ctx, `CREATE TABLE authority_transition (
 singleton boolean PRIMARY KEY CHECK (singleton),previous text NOT NULL,target text NOT NULL,
 plan text NOT NULL,approval text NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
		return "", err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO authority_transition(singleton,previous,target,plan,approval) VALUES (true,$1,$2,$3,$4)`, current, target, plan, review); err != nil {
		return "", err
	}
	result, err := tx.Exec(ctx, `UPDATE netbird_management_ha_deployment SET fingerprint=$1
 WHERE singleton AND fingerprint=$2 AND authority_id=$3 AND initialized`, target, current, id)
	if err != nil || result.RowsAffected() != 1 {
		return "", errors.New("deployment changed while frozen")
	}
	if value, err = cache.Get(ctx, marker).Result(); err != nil || value != id {
		return "", errors.New("deployment marker changed")
	}
	if err = tx.Commit(ctx); err != nil {
		return "", errors.New("commit unconfirmed, reread the same plan")
	}
	return review, nil
}
