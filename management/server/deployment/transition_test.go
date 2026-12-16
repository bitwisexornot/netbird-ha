// transition_test.go|management/server/deployment/transition_test.go|rev 3.0.0
package deployment

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

var transitionDSN = flag.String("transition-test-dsn-file", "", "protected disposable writer DSN")

func TestTransitionWriter(t *testing.T) {
	if *transitionDSN == "" {
		t.Skip("requires disposable writer")
	}
	t.Run("without MCP", func(t *testing.T) { testTransitionWriter(t, false) })
	t.Run("with MCP", func(t *testing.T) { testTransitionWriter(t, true) })
}

func testTransitionWriter(t *testing.T, enrolled bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	db, err := Primary(ctx, *transitionDSN)
	require.NoError(t, err)
	defer db.Close(ctx)
	schema := "transition_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	exec := func(q string, args ...any) { t.Helper(); _, e := db.Exec(ctx, q, args...); require.NoError(t, e) }
	exec("CREATE SCHEMA " + schema)
	defer exec("DROP SCHEMA " + schema + " CASCADE")
	exec("SET search_path=" + schema + ",pg_catalog")
	exec(`CREATE TABLE authority_deployment(id bool,active bool,config_digest text,trust_sha256 text,deployment_id uuid,organization_id uuid,dashboard_stream uuid,cli_stream uuid,operation_id uuid);
 CREATE TABLE netbranch_management_ha_deployment(singleton bool,initialized bool,cluster_id text,authority_id text,fingerprint text);
 CREATE TABLE authority_site(singleton bool,version int,tenant text,issuer text,operation_id uuid,jwks_epoch bigint,jwks_sha256 text);
 CREATE TABLE issuer_scope(stream_id uuid,deployment_id uuid,org_id uuid,issuer text,fault bool,acknowledged bigint,cursor bigint,head_cursor bigint,digest text,head_digest text,blocked bool,deadline timestamptz,anchor_digest text,audience text UNIQUE,epoch bigint);
 CREATE TABLE authority_bindings(subject uuid);
 CREATE TABLE authority_groups(group_id text);
 CREATE TABLE authority_leases(peer_key text,revision bigint,deadline timestamptz,withdrawn_at bigint,dirty bool);
 CREATE TABLE authority_tombstones(subject uuid);
 CREATE TABLE authority_audit(sequence bigserial,action text,principal_digest text,operation_digest text);
 CREATE TABLE authority_receipts(outcome text);
 CREATE TABLE authority_approvals(operation_id uuid);
 CREATE TABLE authority_maintenance(operation_id uuid);
 CREATE FUNCTION authority_immutable_row() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'immutable'; END$$;
 INSERT INTO authority_leases VALUES('unit',1,now()+interval '1 day',0,false);
 INSERT INTO authority_receipts VALUES('pending')`)
	key := func() (Reviewer, ed25519.PrivateKey) {
		p, k, e := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, e)
		return Reviewer{uuid.NewString(), hex.EncodeToString(p)}, k
	}
	i, ik := key()
	n, nk := key()
	c, ck := key()
	tr := Trust{i, n, c, uuid.NewString(), uuid.NewString(), "test", "one"}
	h := func(s string) string { return SHA([]byte(s)) }
	a := Profile{Digest: h("a"), Tenant: "tenant", Issuer: "https://issuer.invalid", DeploymentID: tr.Deployment, OrganizationID: tr.Organization, DashboardStream: uuid.NewString(), CLIStream: uuid.NewString(), MinimumKeyset: h("keys"), MinimumEpoch: 1, PublicSHA256: h("public")}
	b := a
	b.Digest = h("b")
	b.Generation = 1
	b.EndpointPolicy = 1
	var mcp *MCPScope
	if enrolled {
		b.MCPSHA256, b.MCPEpoch = h("initial MCP"), 8
		mcp = &MCPScope{b.MCPSHA256, uuid.NewString(), b.MCPEpoch, strings.Repeat("0", 64), time.Now().Unix() + 1200}
	}
	in := TransitionInputs{a, b, tr, h("trust"), h("old"), h("new"), "redis", 12345, nil, mcp}
	r := TransitionRequest{uuid.NewString(), "prev", h("backup"), h("release"), h("arms"), time.Now().Unix() + 600}
	exec(`INSERT INTO authority_deployment VALUES(true,true,$1,$2,$3,$4,$5,$6,gen_random_uuid())`, a.Digest, in.TrustDigest, a.DeploymentID, a.OrganizationID, a.DashboardStream, a.CLIStream)
	exec(`INSERT INTO authority_site VALUES(true,2,$1,$2,gen_random_uuid(),1,$3)`, a.Tenant, a.Issuer, a.MinimumKeyset)
	exec(`INSERT INTO netbranch_management_ha_deployment VALUES(true,true,$1,$2,$3)`, tr.Cluster, in.RedisID, in.CurrentMarker)
	exec(`INSERT INTO issuer_scope SELECT s,deployment_id,organization_id,$1,false,1,1,1,'anchor','anchor',false,now()+interval '2 minutes',$2,CASE WHEN s=dashboard_stream THEN 'netbranch-dashboard' ELSE 'netbranch-cli' END,1 FROM authority_deployment,unnest(array[dashboard_stream,cli_stream]) AS s`, a.Issuer, h("anchor"))
	exec("UPDATE authority_receipts SET outcome='done'")
	_, err = Rotate(ctx, db, in, r, "plan", nil)
	require.Error(t, err, "missing endpoint migration")
	exec(`CREATE TABLE authority_endpoint_current(
 peer_key text PRIMARY KEY, deployment_digest text NOT NULL, connection_id bytea NOT NULL,boot_digest bytea NOT NULL,
 challenge bytea NOT NULL, sequence bigint NOT NULL, serial bigint NOT NULL,cursor_floor bigint NOT NULL,
 epoch bigint NOT NULL,map_digest bytea NOT NULL,frame_digest bytea NOT NULL,deadline timestamptz NOT NULL,
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp(), applied_at timestamptz,last_receipt bytea,last_applied_at timestamptz)`)
	_, err = Rotate(ctx, db, in, r, "plan", nil)
	require.Error(t, err, "missing unique challenge")
	exec("ALTER TABLE authority_endpoint_current ADD UNIQUE(challenge)")
	exec("INSERT INTO authority_endpoint_current VALUES('peer','digest','x','x','x',1,1,1,1,'x','x',now()+interval '1 hour')")
	_, err = Rotate(ctx, db, in, r, "plan", nil)
	require.Error(t, err, "unexpired endpoint grant")
	exec("UPDATE authority_endpoint_current SET deadline=now()-interval '1 second'")
	exec("UPDATE authority_receipts SET outcome='pending'")
	_, err = Rotate(ctx, db, in, r, "plan", nil)
	require.Error(t, err, "pending operation")
	exec("UPDATE authority_receipts SET outcome='done'")
	gap := in
	gap.Old.Generation = 1
	gap.Next.Generation = 2
	_, err = Rotate(ctx, db, gap, r, "plan", nil)
	require.Error(t, err, "missing predecessor")

	plan, err := Rotate(ctx, db, in, r, "plan", nil)
	require.NoError(t, err)
	sign := func(k ed25519.PrivateKey, duty string) string {
		return hex.EncodeToString(ed25519.Sign(k, append([]byte("netbranch/deployment-transition/v1\x00"+duty+"\x00"), plan...)))
	}
	proof, err := json.Marshal(rotationProof{sign(ik, "identity"), sign(nk, "network"), sign(ck, "custodian")})
	require.NoError(t, err)
	_, err = Rotate(ctx, db, in, r, "apply", []byte("{}"))
	require.Error(t, err)
	exec("UPDATE authority_leases SET revision=2")
	_, err = Rotate(ctx, db, in, r, "apply", proof)
	require.Error(t, err)
	exec("UPDATE authority_leases SET revision=1")
	receipt, err := Rotate(ctx, db, in, r, "apply", proof)
	require.NoError(t, err)
	require.Equal(t, SHA(plan)+"\n", string(receipt))
	again, err := Rotate(ctx, db, in, r, "status", nil)
	require.NoError(t, err)
	require.Equal(t, receipt, again)
	_, err = Rotate(ctx, db, in, r, "apply", proof)
	require.Error(t, err)
	_, err = db.Exec(ctx, "DELETE FROM authority_rotations")
	require.Error(t, err)
	var ok bool
	require.NoError(t, db.QueryRow(ctx, `SELECT config_digest=$1 AND fingerprint=$2 AND authority_id=$3 AND (SELECT bool_and(blocked) FROM issuer_scope) AND (SELECT dirty AND deadline IS NULL AND revision=2 FROM authority_leases) AND (SELECT count(*)=1 FROM authority_audit) FROM authority_deployment CROSS JOIN netbranch_management_ha_deployment`, b.Digest, in.NextMarker, in.RedisID).Scan(&ok))
	require.True(t, ok)
	next := in
	next.Old = b
	next.Next = b
	next.Next.Generation = 2
	next.Next.Digest = h("next")
	next.CurrentMarker = in.NextMarker
	next.NextMarker = h("following")
	nextRequest := r
	nextRequest.Operation = uuid.NewString()
	_, err = Rotate(ctx, db, next, nextRequest, "plan", nil)
	require.NoError(t, err)
	if enrolled {
		// Unrelated renewal above retained the pair. A replacement cannot
		// inherit the epoch or pin a different epoch to unchanged signed bytes.
		changed := next
		candidate := *mcp
		changed.MCP = &candidate
		candidate.Epoch++
		changed.Next.MCPEpoch = candidate.Epoch
		_, err = Rotate(ctx, db, changed, nextRequest, "plan", nil)
		require.Error(t, err, "re-pinned unchanged profile")
		candidate.Previous = mcp.SHA256
		candidate.SHA256 = h("new MCP")
		changed.Next.MCPSHA256 = candidate.SHA256
		for _, epoch := range []int64{7, 8} {
			changed.Next.MCPEpoch = epoch
			candidate.Epoch = epoch
			_, err = Rotate(ctx, db, changed, nextRequest, "plan", nil)
			require.Error(t, err, "replayed or regressing epoch")
		}
		changed.Next.MCPEpoch = 9
		candidate.Epoch = 9
		next = changed
	}
	next.Old.Digest = h("altered")
	exec("UPDATE authority_deployment SET config_digest=$1", next.Old.Digest)
	_, err = Rotate(ctx, db, next, nextRequest, "plan", nil)
	require.Error(t, err, "active profile differs from latest rotation")
	next.Old = b
	exec("UPDATE authority_deployment SET config_digest=$1", b.Digest)
	exec("CREATE TABLE resource_dispatch(phase text)")
	scopeA := RotationResource{uuid.NewString(), "netbranch-proxy-sales", uuid.NewString(), 4}
	scopeB := RotationResource{uuid.NewString(), "netbranch-proxy-support", uuid.NewString(), 9}
	add := func(item RotationResource) {
		exec(`INSERT INTO issuer_scope SELECT $1,deployment_id,organization_id,$2,false,7,7,7,'cursor','cursor',false,now(),$3,$4,$5 FROM authority_deployment`, item.Stream, a.Issuer, h("resource"), item.Audience, item.Epoch)
	}
	add(scopeA)
	_, err = Rotate(ctx, db, next, nextRequest, "plan", nil)
	require.Error(t, err, "unenrolled scope")
	next.Next.ResourceFile = "/protected/resources.json"
	next.Next.ResourceSHA256 = h("profile")
	next.Resources = func(p Profile, end int64) ([]RotationResource, error) {
		require.Equal(t, nextRequest.Expires, end)
		return []RotationResource{scopeB, scopeA, scopeA}, nil
	}
	_, err = Rotate(ctx, db, next, nextRequest, "plan", nil)
	require.Error(t, err, "missing audience")
	add(scopeB)
	resourcePlan, err := Rotate(ctx, db, next, nextRequest, "plan", nil)
	require.NoError(t, err)
	var reviewed transitionPlan
	require.NoError(t, json.Unmarshal(resourcePlan, &reviewed))
	require.Equal(t, []RotationResource{scopeA, scopeB}, reviewed.ResourceScopes)
	require.Equal(t, next.MCP, reviewed.MCP)
	for _, mutation := range []string{"epoch=epoch+1", "org_id=gen_random_uuid()", "stream_id=gen_random_uuid()", "issuer='other'", "fault=true", "anchor_digest=''", "acknowledged=0", "head_cursor=9", "head_digest='other'", "audience='netbranch-proxy-swapped'"} {
		exec("UPDATE issuer_scope SET "+mutation+" WHERE stream_id=$1", scopeA.Stream)
		_, err = Rotate(ctx, db, next, nextRequest, "plan", nil)
		require.Error(t, err, mutation)
		exec("DELETE FROM issuer_scope WHERE audience IN ('netbranch-proxy-sales','netbranch-proxy-swapped')")
		add(scopeA)
	}
	// A second, identical arm enrollment must not generate a second reader.
	plan = resourcePlan
	signed, e := json.Marshal(rotationProof{sign(ik, "identity"), sign(nk, "network"), sign(ck, "custodian")})
	require.NoError(t, e)
	// Restoring the same logical enrollment with a different observation
	// deadline must invalidate the old inventory signature as well.
	exec("UPDATE issuer_scope SET deadline=to_timestamp(1000) WHERE stream_id=$1", scopeA.Stream)
	_, err = Rotate(ctx, db, next, nextRequest, "apply", signed)
	require.Error(t, err, "restored observation changed")
	plan, err = Rotate(ctx, db, next, nextRequest, "plan", nil)
	require.NoError(t, err)
	signed, e = json.Marshal(rotationProof{sign(ik, "identity"), sign(nk, "network"), sign(ck, "custodian")})
	require.NoError(t, e)
	receipt, err = Rotate(ctx, db, next, nextRequest, "apply", signed)
	require.NoError(t, err)
	require.Equal(t, SHA(plan)+"\n", string(receipt))
	status, err := Rotate(ctx, db, next, nextRequest, "status", nil)
	require.NoError(t, err)
	require.Equal(t, receipt, status)
}

func TestRotationPreservesResourceEnrollment(t *testing.T) {
	profile := Profile{CLIStream: uuid.NewString(), DashboardStream: uuid.NewString(), ResourceFile: "/old", ResourceSHA256: SHA([]byte("a"))}
	in := TransitionInputs{Old: profile, Next: profile}
	in.Next.ResourceFile = "/new"
	prior := RotationResource{uuid.NewString(), "netbranch-proxy-sales", uuid.NewString(), 9}
	var proposed []RotationResource
	in.Resources = func(p Profile, until int64) ([]RotationResource, error) {
		if p.ResourceFile == "/old" {
			require.Zero(t, until)
			return []RotationResource{prior}, nil
		}
		require.EqualValues(t, 120, until)
		return proposed, nil
	}
	_, e := rotationResources(in, 120)
	require.Error(t, e, "dropping a previous stream")
	changed := prior
	changed.Epoch++
	proposed = []RotationResource{changed}
	_, e = rotationResources(in, 120)
	require.Error(t, e, "changing the epoch without rollover")
	changed.Resource = uuid.NewString()
	proposed = []RotationResource{prior, changed}
	_, e = rotationResources(in, 120)
	require.Error(t, e, "sharing a stream across resources")
	proposed = []RotationResource{prior, prior}
	got, e := rotationResources(in, 120)
	require.NoError(t, e)
	require.Equal(t, []RotationResource{prior}, got)
}
