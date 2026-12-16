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
	d "github.com/netbirdio/netbird/management/server/deployment"
	"github.com/redis/go-redis/v9"
)

// IdentityCutover changes only the fingerprint, never the deployment ID, key
// material or Redis marker. Both hosts must first compute the same plan while
// the old deployment is isolated. No startup path calls this function.
func IdentityCutover(parent context.Context, cfg *nbconfig.Config, apply bool, approval, peerApproval string, inputsReview ...string) (string, error) {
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
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", managementHABootstrapLock); err != nil {
		return "", err
	}
	generation := authority.SchemaVersion
	table := "authority_transition"
	var digestV2 string
	if cfg.DeploymentFile != "" {
		profile, e := d.Load(cfg.DeploymentFile)
		if e != nil || profile.Match(cfg.Identity) != nil {
			return "", d.ErrInvalid
		}
		generation = 2
		table = "authority_transition_v2"
		digestV2 = profile.Digest
	}
	var current, id, plan, previousOperation string
	err = tx.QueryRow(ctx, `SELECT h.fingerprint,h.authority_id,s.approval_sha256,s.operation_id::text
 FROM netbird_management_ha_deployment h CROSS JOIN authority_site s
 WHERE h.singleton AND h.initialized AND h.cluster_id=$1 AND s.singleton
 AND s.tenant=$2 AND s.issuer=$3 AND s.version=$4 FOR UPDATE`, ha.ClusterID, cfg.Identity.Tenant, cfg.Identity.Issuer, generation).Scan(&current, &id, &plan, &previousOperation)
	if err != nil || id == "" || plan == "" {
		return "", errors.New("no matching initialized deployment and approved site")
	}
	raw, err := hex.DecodeString(current)
	if err != nil || len(raw) != 32 {
		return "", errors.New("invalid previous fingerprint")
	}
	value, err := cache.Get(ctx, marker).Result()
	if err != nil || value != id {
		return "", errors.New("unexpected Redis deployment marker")
	}
	var recorded bool
	if err = tx.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", table).Scan(&recorded); err != nil {
		return "", err
	}
	if recorded {
		var receipt string
		err = tx.QueryRow(ctx, `SELECT approval FROM `+table+` WHERE singleton AND target=$1 AND plan=$2`, target, plan).Scan(&receipt)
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
	if len(inputsReview) != 2 {
		return "", d.ErrInvalid
	}
	var mapping, permissions, trustDigest string
	if err = tx.QueryRow(ctx, `SELECT mapping_sha256,permissions_sha256,trust_sha256 FROM authority_approvals WHERE operation_id=$1 AND purpose='principal-existing' FOR SHARE`, previousOperation).Scan(&mapping, &permissions, &trustDigest); err != nil {
		return "", d.ErrInvalid
	}
	trust, anchored, e := d.ReadTrust(inputsReview[0])
	if e != nil || anchored != trustDigest || trust.Cluster != ha.ClusterID {
		return "", d.ErrInvalid
	}
	if generation == 2 {
		var installed bool
		if tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM authority_deployment WHERE id AND active AND trust_sha256=$1 AND config_digest=$2 AND predecessor_sha256=$3)`, trustDigest, digestV2, plan).Scan(&installed) != nil || !installed {
			return "", d.ErrInvalid
		}
	}
	scope := d.Scope{Purpose: "identity-cutover", Tenant: cfg.Identity.Tenant, Issuer: cfg.Identity.Issuer, Source: current, Target: target, Predecessor: previousOperation, Earlier: plan, Mapping: mapping, Permissions: permissions}
	proof, e := d.CheckMigration(ctx, inputsReview[0], inputsReview[1], scope, []byte(review+"\n"), func(ctx context.Context, raw string) (string, error) {
		var packet string
		err := tx.QueryRow(ctx, d.PacketSQL, raw).Scan(&packet)
		return packet, err
	})
	if e != nil || proof.Trust != trustDigest {
		return "", d.ErrInvalid
	}
	if _, e = tx.Exec(ctx, d.EvidenceInsert, proof.Args()...); e != nil {
		return "", d.ErrInvalid
	}
	if _, err = tx.Exec(ctx, `CREATE TABLE `+table+` (
 singleton boolean PRIMARY KEY CHECK (singleton),previous text NOT NULL,target text NOT NULL,
 plan text NOT NULL,approval text NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
		return "", err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO `+table+`(singleton,previous,target,plan,approval) VALUES (true,$1,$2,$3,$4)`, current, target, plan, review); err != nil {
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
