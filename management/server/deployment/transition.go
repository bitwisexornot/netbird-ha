// transition.go|management/server/deployment/transition.go|rev 3.0.0
package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// TransitionRequest requires an operator-controlled drain. Two independent
// reviewers and the release custodian sign the resulting deterministic plan.
type TransitionRequest struct {
	Operation    string `json:"operationID"`
	PreviousFile string `json:"previousFile"`
	Backup       string `json:"backupSHA256"`
	Release      string `json:"releaseSHA256"`
	Assignments  string `json:"assignmentsSHA256"`
	Expires      int64  `json:"expires"`
}

type TransitionInputs struct {
	Old, Next                                       Profile
	Trust                                           Trust
	TrustDigest, CurrentMarker, NextMarker, RedisID string
	Lock                                            int64
	// Parses the approved public signing profile without loading private seeds.
	// The successor must remain valid through the complete approval window.
	Resources func(Profile, int64) ([]RotationResource, error)
	MCP       *MCPScope
}

// RotationResource is the exact issuer enrollment shared across proxy arms.
type RotationResource struct {
	Resource string `json:"resourceID"`
	Audience string `json:"audience"`
	Stream   string `json:"streamID"`
	Epoch    int64  `json:"epoch"`
}

var resourceAudience = regexp.MustCompile(`^netbird-proxy-[a-z0-9][a-z0-9-]{0,44}$`)

func rotationResources(in TransitionInputs, expires int64) ([]RotationResource, error) {
	enrolled := func(p Profile, until int64) (map[string]RotationResource, error) {
		roster := map[string]RotationResource{}
		if p.ResourceFile == "" {
			if p.ResourceSHA256 != "" {
				return nil, ErrInvalid
			}
			return roster, nil
		}
		if in.Resources == nil || !ValidHash(p.ResourceSHA256) {
			return nil, ErrInvalid
		}
		entries, e := in.Resources(p, until)
		if e != nil || len(entries) > 256 {
			return nil, ErrInvalid
		}
		streams := map[string]string{}
		audiences := map[string]string{}
		for _, entry := range entries {
			if !ID(entry.Resource) || !ID(entry.Stream) || entry.Stream == p.CLIStream || entry.Stream == p.DashboardStream ||
				!resourceAudience.MatchString(entry.Audience) || entry.Epoch < 1 ||
				streams[entry.Stream] != "" && streams[entry.Stream] != entry.Resource ||
				audiences[entry.Audience] != "" && audiences[entry.Audience] != entry.Resource {
				return nil, ErrInvalid
			}
			if old, exists := roster[entry.Resource]; exists && old != entry {
				return nil, ErrInvalid
			}
			roster[entry.Resource] = entry
			streams[entry.Stream], audiences[entry.Audience] = entry.Resource, entry.Resource
		}
		return roster, nil
	}
	old, e := enrolled(in.Old, 0)
	if e != nil {
		return nil, e
	}
	next, e := enrolled(in.Next, expires)
	if e != nil {
		return nil, e
	}
	// A profile renewal cannot silently repurpose or erase an enrolled stream.
	for id, prior := range old {
		if next[id] != prior {
			return nil, ErrInvalid
		}
	}
	result := make([]RotationResource, 0, len(next))
	for _, entry := range next {
		result = append(result, entry)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Audience < result[j].Audience })
	return result, nil
}

type rotationProof struct {
	Identity  string `json:"identity"`
	Network   string `json:"network"`
	Custodian string `json:"custodian"`
}
type transitionPlan struct {
	Version        int                `json:"version"`
	Operation      string             `json:"operationID"`
	Deployment     string             `json:"deploymentID"`
	From           string             `json:"previousSHA256"`
	To             string             `json:"deploymentSHA256"`
	Generation     int64              `json:"generation"`
	PreviousMarker string             `json:"previousMarker"`
	NewMarker      string             `json:"newMarker"`
	Database       string             `json:"database"`
	Inventory      string             `json:"inventorySHA256"`
	Trust          string             `json:"trustSHA256"`
	Backup         string             `json:"backupSHA256"`
	Release        string             `json:"releaseSHA256"`
	Assignments    string             `json:"assignmentsSHA256"`
	Expires        int64              `json:"expires"`
	ResourceScopes []RotationResource `json:"resourceScopes,omitempty"`
	MCP            *MCPScope          `json:"mcpScope,omitempty"`
}

const rotateDDL = `CREATE TABLE IF NOT EXISTS authority_rotations(
 operation_id uuid PRIMARY KEY, generation bigint UNIQUE NOT NULL CHECK(generation>0),
 previous text NOT NULL UNIQUE, target text NOT NULL UNIQUE, request_sha256 text NOT NULL, plan_sha256 text NOT NULL UNIQUE,
 approved_plan jsonb NOT NULL, signatures jsonb NOT NULL, recorded_at timestamptz NOT NULL DEFAULT clock_timestamp());
 REVOKE ALL ON authority_rotations FROM PUBLIC;
 CREATE OR REPLACE TRIGGER authority_rotation_immutable BEFORE UPDATE OR DELETE ON authority_rotations
 FOR EACH ROW EXECUTE FUNCTION authority_immutable_row()`

const rotationInventory = `SELECT current_database()||'/'||current_schema()||'/'||(SELECT oid::text FROM pg_database WHERE datname=current_database()),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(d),to_jsonb(h),to_jsonb(s),
 (SELECT jsonb_agg(to_jsonb(b) ORDER BY subject) FROM authority_bindings b),
 (SELECT jsonb_agg(to_jsonb(g) ORDER BY group_id) FROM authority_groups g),
 (SELECT jsonb_agg(to_jsonb(i) ORDER BY stream_id) FROM issuer_scope i),
 (SELECT jsonb_agg(to_jsonb(l) ORDER BY peer_key) FROM authority_leases l),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY subject) FROM authority_tombstones t),
 (SELECT max(sequence) FROM authority_audit))::text,'UTF8')),'hex')
 FROM authority_deployment d CROSS JOIN netbird_management_ha_deployment h CROSS JOIN authority_site s
 WHERE d.id AND d.active AND d.config_digest=$1 AND d.trust_sha256=$2 AND d.deployment_id=$3 AND d.organization_id=$4
 AND d.dashboard_stream=$5 AND d.cli_stream=$6 AND h.singleton AND h.initialized AND h.cluster_id=$7 AND h.authority_id=$8 AND h.fingerprint=$9
 AND s.singleton AND s.version=2 AND s.issuer=$10 AND s.tenant=$11
 AND (s.jwks_epoch<$12 OR (s.jwks_epoch=$12 AND s.jwks_sha256=$13))
 AND NOT EXISTS (SELECT FROM authority_receipts WHERE outcome='pending')
 AND NOT EXISTS (SELECT FROM issuer_scope WHERE deployment_id<>$3 OR org_id<>$4 OR issuer<>$10
   OR fault OR anchor_digest='' OR cursor<1 OR acknowledged<>cursor OR head_cursor<>cursor OR head_digest<>digest)
 AND EXISTS(SELECT FROM issuer_scope WHERE stream_id=$5 AND audience='netbird-dashboard')
 AND EXISTS(SELECT FROM issuer_scope WHERE stream_id=$6 AND audience='netbird-cli')
 AND (SELECT count(*) FROM issuer_scope)=2+jsonb_array_length($15::jsonb)
 AND NOT EXISTS (SELECT FROM jsonb_to_recordset($15::jsonb) AS r("streamID" uuid,audience text,epoch bigint)
   WHERE NOT EXISTS(SELECT FROM issuer_scope i WHERE i.stream_id=r."streamID" AND i.audience=r.audience AND i.epoch=r.epoch))
 AND NOT EXISTS(SELECT FROM authority_approvals WHERE operation_id=$14)
 AND NOT EXISTS(SELECT FROM authority_maintenance WHERE operation_id=$14)
 AND d.operation_id<>$14 AND s.operation_id<>$14`

func compatibleTransition(in TransitionInputs, r TransitionRequest) bool {
	a, b := in.Old, in.Next
	return ID(r.Operation) && ValidHash(r.Backup) && ValidHash(r.Release) && ValidHash(r.Assignments) && in.Trust.Valid() && ValidHash(in.TrustDigest) && in.RedisID != "" &&
		ValidHash(in.CurrentMarker) && ValidHash(in.NextMarker) && in.CurrentMarker != in.NextMarker && a.Digest != b.Digest && ValidHash(a.Digest) && ValidHash(b.Digest) &&
		a.DeploymentID == in.Trust.Deployment && a.OrganizationID == in.Trust.Organization &&
		a.DeploymentID == b.DeploymentID && a.OrganizationID == b.OrganizationID && a.PublicSHA256 == b.PublicSHA256 && a.Issuer == b.Issuer && a.Tenant == b.Tenant &&
		a.CLIStream == b.CLIStream && a.DashboardStream == b.DashboardStream && a.Generation >= 0 && b.Generation > 0 && b.Generation == a.Generation+1 &&
		b.EndpointPolicy <= 1 && b.EndpointPolicy >= a.EndpointPolicy && (a.PlacementFile == "" || b.PlacementFile != "") &&
		(b.MinimumEpoch > a.MinimumEpoch || b.MinimumEpoch == a.MinimumEpoch && a.MinimumKeyset == b.MinimumKeyset)
}

// EndpointProjectionReady verifies the migration layout, the two uniqueness
// guarantees used for receipt rotation, and that earlier grants have drained.
// The offline writer locks the projection before the final check on apply.
func EndpointProjectionReady(ctx context.Context, tx pgx.Tx) bool {
	var ok bool
	const check = `SELECT EXISTS (
 SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace ns ON ns.oid=c.relnamespace
 WHERE c.oid=to_regclass('authority_endpoint_current') AND ns.nspname=current_schema()
 AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity
 AND has_table_privilege(c.oid,'SELECT') AND has_table_privilege(c.oid,'UPDATE') AND has_table_privilege(c.oid,'INSERT')
 AND NOT EXISTS(SELECT FROM (VALUES
 ('peer_key','text',true), ('deployment_digest','text',true),
 ('connection_id','bytea',true), ('boot_digest','bytea',true), ('challenge','bytea',true),
 ('sequence','bigint',true), ('serial','bigint',true), ('cursor_floor','bigint',true), ('epoch','bigint',true),
 ('map_digest','bytea',true), ('frame_digest','bytea',true), ('deadline','timestamptz',true),
 ('issued_at','timestamptz',true), ('applied_at','timestamptz',false),
 ('last_receipt','bytea',false), ('last_applied_at','timestamptz',false)) AS need(col,typ,nn)
 WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0
 AND NOT a.attisdropped AND a.attname=need.col AND a.atttypid=need.typ::regtype
 AND a.attnotnull=need.nn AND (a.attname<>'issued_at' OR a.atthasdef)))
 AND NOT EXISTS (SELECT FROM (VALUES ('peer_key','p'),('challenge','u')) AS need(col,kind)
 WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_attribute a
 ON a.attrelid=c.oid AND a.attname=need.col WHERE k.conrelid=c.oid AND k.contype::text=need.kind
 AND NOT k.condeferrable AND k.convalidated AND k.conkey=ARRAY[a.attnum])))`
	if tx.QueryRow(ctx, check).Scan(&ok) != nil || !ok {
		return false
	}
	return tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM authority_endpoint_current WHERE deadline>clock_timestamp())`).Scan(&ok) == nil && ok
}

// Match both the generation and its predecessor digest. A restored or
// truncated journal must not authorize a second successor.
func matchesHistory(ctx context.Context, tx pgx.Tx, old Profile) bool {
	var exists, ok bool
	if tx.QueryRow(ctx, `SELECT to_regclass('authority_rotations') IS NOT NULL`).Scan(&exists) != nil {
		return false
	}
	if !exists {
		return old.Generation == 0
	}
	if _, e := tx.Exec(ctx, "LOCK TABLE authority_rotations IN SHARE ROW EXCLUSIVE MODE"); e != nil {
		return false
	}
	return tx.QueryRow(ctx, `SELECT count(*)=$1::bigint AND COALESCE(max(generation),0)=$1
 AND ($1=0 OR count(*) FILTER (WHERE generation=$1 AND target=$2)=1) FROM authority_rotations`, old.Generation, old.Digest).Scan(&ok) == nil && ok
}

// Rotate requires a fenced writable primary and the live Redis identity.
// Only a read of the original operation can recover an ambiguous commit.
func Rotate(ctx context.Context, db *pgx.Conn, in TransitionInputs, r TransitionRequest, action string, signatures []byte) ([]byte, error) {
	if !compatibleTransition(in, r) || (action != "plan" && action != "apply" && action != "status") || (action == "apply") != (len(signatures) > 0) {
		return nil, ErrInvalid
	}
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return nil, err
	}
	defer func() {
		if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
			_ = db.Close(ctx)
		}
	}()
	if _, err = tx.Exec(ctx, `SET LOCAL lock_timeout='3s'; SET LOCAL TIME ZONE 'UTC'`); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", in.Lock); err != nil {
		return nil, err
	}
	old, next := in.Old, in.Next
	input, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if action == "status" {
		var receipt string
		if tx.QueryRow(ctx, `SELECT plan_sha256 FROM authority_rotations WHERE operation_id=$1 AND request_sha256=$2 AND previous=$3 AND target=$4 AND approved_plan->>'trustSHA256'=$5`, r.Operation, SHA(input), old.Digest, next.Digest, in.TrustDigest).Scan(&receipt) != nil {
			return nil, ErrInvalid
		}
		return []byte(receipt + "\n"), nil
	}
	if left := r.Expires - time.Now().Unix(); left <= 0 || left > 86400 {
		return nil, ErrInvalid
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE authority_site,authority_deployment,netbird_management_ha_deployment,issuer_scope,authority_bindings,authority_groups,authority_leases,authority_receipts,authority_tombstones,authority_audit,authority_maintenance,authority_approvals IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return nil, err
	}
	if !matchesHistory(ctx, tx, old) {
		return nil, ErrInvalid
	}
	if next.EndpointPolicy == 1 {
		if _, e := tx.Exec(ctx, "LOCK TABLE authority_endpoint_current IN SHARE ROW EXCLUSIVE MODE"); e != nil || !EndpointProjectionReady(ctx, tx) {
			return nil, ErrInvalid
		}
	}
	var hasResources, hasCredentials bool
	if tx.QueryRow(ctx, `SELECT to_regclass('resource_dispatch') IS NOT NULL,to_regclass('credential_v2.operations') IS NOT NULL`).Scan(&hasResources, &hasCredentials) != nil || !hasResources && (old.ResourceFile != "" || next.ResourceFile != "") || !hasCredentials && (old.CredentialFile != "" || next.CredentialFile != "") {
		return nil, ErrInvalid
	}
	for _, check := range []struct {
		enabled          bool
		table, predicate string
	}{{hasResources, "resource_dispatch", "phase IN ('reserved','dispatched')"}, {hasCredentials, "credential_v2.operations", "outcome IN ('pending','unconfirmed')"}} {
		if !check.enabled {
			continue
		}
		if _, err = tx.Exec(ctx, "LOCK TABLE "+check.table+" IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return nil, err
		}
		var clear bool
		if tx.QueryRow(ctx, "SELECT NOT EXISTS(SELECT FROM "+check.table+" WHERE "+check.predicate+")").Scan(&clear) != nil || !clear {
			return nil, ErrInvalid
		}
	}
	resources, e := rotationResources(in, r.Expires)
	if e != nil {
		return nil, e
	}
	if !rotationMCP(in, resources, r.Expires) {
		return nil, ErrInvalid
	}
	resourceJSON, e := json.Marshal(resources)
	if e != nil {
		return nil, e
	}
	var dbid, inventory string
	if err = tx.QueryRow(ctx, rotationInventory, old.Digest, in.TrustDigest, old.DeploymentID, old.OrganizationID, old.DashboardStream, old.CLIStream, in.Trust.Cluster, in.RedisID, in.CurrentMarker, old.Issuer, old.Tenant, next.MinimumEpoch, next.MinimumKeyset, r.Operation, string(resourceJSON)).Scan(&dbid, &inventory); err != nil {
		return nil, ErrInvalid
	}
	plan := transitionPlan{1, r.Operation, next.DeploymentID, old.Digest, next.Digest, next.Generation, in.CurrentMarker, in.NextMarker, dbid, inventory, in.TrustDigest, r.Backup, r.Release, r.Assignments, r.Expires, resources, in.MCP}
	raw, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if action == "plan" {
		return raw, nil
	}
	var sig rotationProof
	if Decode(signatures, &sig) != nil {
		return nil, ErrInvalid
	}
	for _, pair := range []struct {
		duty string
		who  Reviewer
		sig  string
	}{{"identity", in.Trust.Identity, sig.Identity}, {"network", in.Trust.Network, sig.Network}, {"custodian", in.Trust.Custodian, sig.Custodian}} {
		if !pair.who.Verify(append([]byte("netbird-ha/deployment-transition/v1\x00"+pair.duty+"\x00"), raw...), pair.sig) {
			return nil, ErrInvalid
		}
	}
	if _, err = tx.Exec(ctx, rotateDDL); err != nil {
		return nil, err
	}
	digest := SHA(raw)
	cmd, err := tx.Exec(ctx, `INSERT INTO authority_rotations(operation_id,generation,previous,target,request_sha256,plan_sha256,approved_plan,signatures)
 SELECT $1::uuid,$2::bigint,$3,$4,$5,$6,$7::jsonb,$8::jsonb WHERE clock_timestamp()<to_timestamp($9) AND
 COALESCE((SELECT max(generation) FROM authority_rotations),0)=$2::bigint-1
 AND ($2::bigint=1 OR EXISTS (SELECT FROM authority_rotations WHERE generation=$2::bigint-1 AND target=$3))`, r.Operation, next.Generation, old.Digest, next.Digest, SHA(input), digest, string(raw), string(signatures), r.Expires)
	if err != nil || cmd.RowsAffected() != 1 {
		return nil, ErrInvalid
	}
	cmd, err = tx.Exec(ctx, `UPDATE authority_deployment SET config_digest=$1 WHERE id AND active AND config_digest=$2`, next.Digest, old.Digest)
	if err != nil || cmd.RowsAffected() != 1 {
		return nil, ErrInvalid
	}
	cmd, err = tx.Exec(ctx, `UPDATE netbird_management_ha_deployment SET fingerprint=$1 WHERE singleton AND initialized AND fingerprint=$2 AND authority_id=$3`, in.NextMarker, in.CurrentMarker, in.RedisID)
	if err != nil || cmd.RowsAffected() != 1 {
		return nil, ErrInvalid
	}
	if _, err = tx.Exec(ctx, `UPDATE issuer_scope SET blocked=true,deadline='-infinity';
 UPDATE authority_leases SET revision=revision+1,deadline=NULL,dirty=true,withdrawn_at=greatest(withdrawn_at,floor(extract(epoch FROM clock_timestamp()))::bigint)`); err != nil {
		return nil, err
	}
	cmd, err = tx.Exec(ctx, `INSERT INTO authority_audit(action,principal_digest,operation_digest)
 SELECT 'deployment.rotate',$1,$2 WHERE clock_timestamp()<to_timestamp($3)`, in.TrustDigest, digest, r.Expires)
	if err != nil || cmd.RowsAffected() != 1 || time.Now().Unix() >= r.Expires {
		return nil, ErrInvalid
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return []byte(digest + "\n"), nil
}
