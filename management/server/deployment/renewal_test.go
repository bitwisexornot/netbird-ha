// renewal_test.go|management/server/deployment/renewal_test.go|rev 2.1.0
//go:build linux

package deployment

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestRenewalChain(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("guest requires protected root inputs")
	}
	dir := t.TempDir()
	key := func() (Reviewer, ed25519.PrivateKey) {
		pub, k, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		return Reviewer{Operator: uuid.NewString(), PublicKey: hex.EncodeToString(pub)}, k
	}
	i, ik := key()
	n, nk := key()
	c, ck := key()
	trust := Trust{i, n, c, uuid.NewString(), uuid.NewString(), "lab", "one"}
	digest := SHA([]byte("test"))
	scope := Scope{Purpose: "identity-cutover", Operation: uuid.NewString(), Tenant: "example", Issuer: "https://test.invalid", Source: digest, Target: SHA([]byte("target")), Mapping: digest, Permissions: digest, Backup: digest, Predecessor: uuid.NewString(), Earlier: digest}
	now := time.Now()
	review := SHA([]byte("cutover"))
	report := []byte(review + "\n")
	p := Plan{1, scope.Operation, trust.Organization, trust.Deployment, scope.Purpose, scope.Tenant, scope.Issuer, trust.Environment, trust.Cluster, scope.Source, scope.Target, scope.Mapping, scope.Permissions, scope.Backup, review, &scope.Predecessor, &scope.Earlier, now.Unix() - 10}
	marshal := func(v any) []byte { b, err := json.Marshal(v); require.NoError(t, err); return b }
	write := func(raw []byte) string {
		path := filepath.Join(dir, uuid.NewString())
		require.NoError(t, os.WriteFile(path, raw, 0600))
		return path
	}
	sign := func(key ed25519.PrivateKey, msg []byte) string { return hex.EncodeToString(ed25519.Sign(key, msg)) }
	approval := func(version string, plan Plan, raw []byte, at int64) (string, []byte) {
		rb := Readback{Operation: plan.Operation, Purpose: plan.Purpose, Review: review, Packet: SHA(raw), Status: "approved", Expires: plan.Expires}
		for _, r := range []struct {
			who          Reviewer
			duty, status string
		}{{i, "identity", "pending"}, {n, "network", "approved"}} {
			rb.Signoffs = append(rb.Signoffs, Signoff{plan.Operation, plan.Purpose, review, rb.Packet, r.status, r.who.Operator, r.duty, plan.Expires, at})
		}
		rr := marshal(rb)
		a := Approvals{PlanFile: write(raw), ReceiptFile: write(rr), IdentitySignature: sign(ik, signoffMessage(version, "identity", i.Operator, report, raw)), NetworkSignature: sign(nk, signoffMessage(version, "network", n.Operator, report, raw)), CustodianSignature: sign(ck, []byte("netbird-ha/readback/"+version+"\x00"+SHA(raw)+"\x00"+SHA(rr)))}
		return write(marshal(a)), rr
	}
	first, original := approval("v1", p, marshal(p), now.Add(-time.Minute).UnixMilli())
	backup := SHA([]byte("new backup"))
	fresh := renewalPlan{p, p.Operation, SHA(marshal(p)), SHA(original), RenewalInventory(scope, backup)}
	fresh.Version = 2
	fresh.Operation = uuid.NewString()
	fresh.Expires = now.Unix() + 1200
	second, renewed := approval("v2", fresh.Plan, marshal(fresh), now.UnixMilli())
	bundle := RenewalBundle{2, []string{first, second}, backup}
	hash := func(_ context.Context, v string) (string, error) { return SHA([]byte(v)), nil }
	verify := func(b RenewalBundle, s Scope, at time.Time) (string, error) {
		return verifyRenewals(t.Context(), trust, s, marshal(b), report, hash, at)
	}
	var archived Archived
	scope.Original = &archived
	got, e := verify(bundle, scope, now)
	require.NoError(t, e)
	require.Equal(t, SHA(renewed), got)
	require.Equal(t, Archived{Plan: SHA(marshal(p)), Packet: SHA(marshal(p)), Receipt: SHA(original), CurrentBackup: backup, Expires: fresh.Expires}, archived)
	path := write(marshal(bundle))
	_, e = VerifyFiles(t.Context(), trust, scope, path, report, hash)
	require.Error(t, e, "fallback source digest is not a current inventory")
	require.Empty(t, archived)
	scope.Inventory = scope.Source
	noArchive := scope
	noArchive.Original = nil
	_, e = VerifyFiles(t.Context(), trust, noArchive, path, report, hash)
	require.Error(t, e, "initial conversions cannot consume successor bundles")
	receipt, e := VerifyFiles(t.Context(), trust, scope, path, report, hash)
	require.NoError(t, e)
	require.Equal(t, SHA(renewed), receipt)
	require.Equal(t, SHA(original), archived.Receipt)
	require.Equal(t, backup, archived.CurrentBackup)
	swapped := bundle
	swapped.CurrentBackup = digest
	_, e = verify(swapped, scope, now)
	require.Error(t, e)
	_, e = verify(bundle, scope, now.Add(time.Hour))
	require.Error(t, e)
	changed := scope
	changed.Inventory = review
	_, e = verify(bundle, changed, now)
	require.Error(t, e)
	bad := bundle
	bad.Files = []string{second, first}
	_, e = verify(bad, scope, now)
	require.Error(t, e)
	fresh.PredecessorReceipt = review
	altered, _ := approval("v2", fresh.Plan, marshal(fresh), now.UnixMilli())
	bad.Files = []string{first, altered}
	_, e = verify(bad, scope, now)
	require.Error(t, e)
}
