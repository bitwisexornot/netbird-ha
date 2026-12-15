// activation_test.go|management/server/workload/activation_test.go|rev 2.0.0
package workload

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netbirdio/netbird/management/server/deployment"
	"github.com/netbirdio/netbird/management/server/issuerstate/transport"
)

func TestReviewCustody(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned test inputs in isolated QEMU guest")
	}
	root := t.TempDir()
	p := deployment.Profile{DeploymentID: uid(), OrganizationID: uid(), Tenant: "tenant", Issuer: "https://issuer.test", CLIStream: uid(), MinimumEpoch: 1, CredentialFile: filepath.Join(root, "private.json")}
	e := enrollment{Version: 2, Archive: key(), ReviewKeys: map[string]string{}, Boundaries: map[string]string{}, BoundaryHashes: map[string]string{}, Duties: map[string]reference{}, ReleaseFile: filepath.Join(root, "release.json")}
	keys := map[string]ed25519.PrivateKey{}
	for _, name := range append([]string{"release"}, reviewers...) {
		k := ed25519.NewKeyFromSeed(random())
		keys[name] = k
		pub := raw.EncodeToString(k.Public().(ed25519.PublicKey))
		if name == "release" {
			e.ReleaseKey = pub
		} else {
			e.ReviewKeys[name] = pub
		}
	}
	write := func(path, label string, obj any) string {
		data, err := json.Marshal(obj)
		must(t, err)
		must(t, os.WriteFile(path, data, 0600))
		for name, k := range keys {
			signature := ed25519.Sign(k, append([]byte(label+"/"+name+"\x00"), data...))
			must(t, os.WriteFile(path+"."+name+".sig", signature, 0600))
		}
		return digest(data)
	}
	pins := func(names string) map[string]string {
		out := map[string]string{}
		for _, name := range strings.Fields(names) {
			out[name] = key()
		}
		return out
	}
	acct := uid()
	b := boundary{Contract: boundaryVersion, Pair: "pair", Generation: uid(), Revision: 4, Archive: e.Archive,
		Files:  pins("identity.json dashboard.json portalguard.json traefik.yml traefik.routes.yml"),
		Policy: map[string]any{"authentication": "user-only", "machineEnrollment": true, "setupEnrollment": true, "patAuthentication": true, "workloadCredentials": "service-identity-only", "nativeRenewal": "fresh-interactive", "browserSSH": false, "browserRDP": false, "browserVNC": false, "interactiveProxy": false, "privateProxy": "live-management-per-request", "reuseDecision": false, "decisionTimeoutSeconds": 5},
		Issuer: map[string]string{"issuer": p.Issuer, "tenant": p.Tenant, "orgId": p.OrganizationID, "cliAudience": audience, "dashboardAudience": "netbird-dashboard",
			"cliAddress": "10.0.0.1:443", "dashboardAddress": "10.0.0.2:443", "clientOrigin": "https://cli.test", "dashboardOrigin": "https://portal.test", "cliLeafSha256": key(), "dashboardLeafSha256": key()},
		Evidence:   pins("managementBinary managementConfiguration portalguardBinary proxyBinary nativeClient authenticationRefusals nativeRenewal browserRefusals privateProxyDecisions managementPreflight eventsPreflight dashboardProfile cliProfile"),
		Activation: activation{protocol, p.DeploymentID, p.CLIStream, 1, time.Now().Unix() + 300, map[string]scope{}, pins("N1 N2 N3 N4")}}
	b.Migration.Plan = key()
	b.Migration.Reviewed = b.Migration.Plan
	b.Migration.Owner = uid()
	b.Release = write(e.ReleaseFile, releaseVersion, release{releaseVersion, b.Pair, b.Generation, b.Revision, time.Now().Unix() + 310, b.Archive, b.Evidence["managementBinary"], b.Evidence["portalguardBinary"], b.Evidence["proxyBinary"], b.Evidence["nativeClient"]})
	for _, arm := range []string{"A", "B"} {
		b.Arm = arm
		for f, r := range families {
			b.Activation.Scopes[f] = scope{f, issuerPath, r.Port, audience, r.Actions, 5, 5, key(), key(), key(), key(), key(), key(), key(), key(), 2, acct}
			e.Duties[f] = reference{"A", filepath.Join(root, f+".json"), key()}
		}
		path := filepath.Join(root, arm+".json")
		e.Boundaries[arm] = path
		e.BoundaryHashes[arm] = write(path, boundaryVersion, b)
	}
	p.CredentialSHA256 = write(p.CredentialFile, domain+"/site", e)
	data, er := deployment.Read(p.CredentialFile)
	must(t, er)
	assert(t, signed(p.CredentialFile, domain+"/site", data, e.ReviewKeys, reviewers))
	var v enrollment
	must(t, transport.Decode(data, &v))
	data, er = deployment.Read(e.ReleaseFile)
	must(t, er)
	var rs release
	must(t, transport.Decode(data, &rs))
	assert(t, signed(e.ReleaseFile, releaseVersion, data, map[string]string{"release": e.ReleaseKey, "migration": e.ReviewKeys["migration"]}, []string{"release", "migration"}))
	seen := map[string]bool{}
	docs := map[string]boundary{}
	for _, arm := range []string{"A", "B"} {
		data, er = deployment.Read(e.Boundaries[arm])
		must(t, er)
		var parsed boundary
		must(t, transport.Decode(data, &parsed))
		assert(t, parsed.check(p, arm, e.Archive, seen))
		assert(t, rs.matches(parsed))
		docs[arm] = parsed
	}
	assert(t, compatible(docs["A"], docs["B"]))
	doc, _, err := loadEnrollment(p, "pat")
	must(t, err)
	assert(t, doc.Arm == "A")
	_, _, err = loadEnrollment(p, "unknown")
	assert(t, err != nil)
	p.MinimumEpoch = 2
	_, _, err = loadEnrollment(p, "machine")
	assert(t, err != nil)
	p.MinimumEpoch = 1
	must(t, os.WriteFile(e.Boundaries["B"]+".credential-reviewer-b.sig", random(), 0600))
	_, _, err = loadEnrollment(p, "setup")
	assert(t, err != nil)
}
