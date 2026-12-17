// activation_test.go|management/server/workload/activation_test.go|rev 4.2.0
package workload

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

func TestReviewCustody(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned test inputs in isolated QEMU guest")
	}
	root := t.TempDir()
	p := deployment.Profile{DeploymentID: uid(), OrganizationID: uid(), Tenant: "tenant", Issuer: "https://issuer.test", CLIStream: uid(), MinimumEpoch: 1, CredentialFile: filepath.Join(root, "private.json")}
	e := enrollment{Version: 3, Qualification: map[string]qualification{}, Archive: key(), ReviewKeys: map[string]string{}, Boundaries: map[string]string{}, BoundaryHashes: map[string]string{}, Duties: map[string]reference{}, ReleaseFile: filepath.Join(root, "release.json")}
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
		Policy: map[string]any{"authentication": "user-only", "machineEnrollment": false, "setupEnrollment": false, "patAuthentication": true, "workloadCredentials": "service-identity-only", "nativeRenewal": "fresh-interactive", "browserSSH": true, "browserRDP": false, "browserVNC": true, "interactiveProxy": false, "privateProxy": "live-management-per-request", "reuseDecision": false, "decisionTimeoutSeconds": 5},
		Issuer: map[string]string{"issuer": p.Issuer, "tenant": p.Tenant, "orgId": p.OrganizationID, "cliAudience": audience, "dashboardAudience": "netbranch-dashboard",
			"cliAddress": "10.0.0.1:443", "dashboardAddress": "10.0.0.2:443", "clientOrigin": "https://cli.test", "dashboardOrigin": "https://portal.test", "cliLeafSha256": key(), "dashboardLeafSha256": key()},
		Evidence:   pins("managementBinary managementConfiguration portalguardBinary proxyBinary nativeClient authenticationRefusals nativeRenewal browserRefusals privateProxyDecisions managementPreflight eventsPreflight dashboardProfile cliProfile"),
		Activation: activation{protocol, p.DeploymentID, p.CLIStream, 1, time.Now().Unix() + 300, map[string]scope{}, pins("N3")}}
	b.Commissioning.Plan = key()
	b.Commissioning.Reviewed = b.Commissioning.Plan
	b.Commissioning.Owner = uid()
	b.Release = write(e.ReleaseFile, releaseVersion, release{releaseVersion, b.Pair, b.Generation, b.Revision, time.Now().Unix() + 310, b.Archive, b.Evidence["managementBinary"], b.Evidence["portalguardBinary"], b.Evidence["proxyBinary"], b.Evidence["nativeClient"]})
	for _, arm := range []string{"A", "B"} {
		b.Arm = arm
		for f, r := range families {
			if f != "pat" {
				continue
			}
			b.Activation.Scopes[f] = scope{f, issuerPath, r.Port, audience, r.Actions, 5, 5, key(), key(), key(), key(), key(), key(), key(), key(), 2, acct}
			e.Duties[f] = reference{Arm: "A", File: filepath.Join(root, f+".json"), Digest: key()}
		}
		path := filepath.Join(root, arm+".json")
		e.Boundaries[arm] = path
		e.BoundaryHashes[arm] = write(path, boundaryVersion, b)
		e.Qualification[arm] = qualification{"pat", e.BoundaryHashes[arm], p.CLIStream, 1, time.Now().Unix() - 1, b.Activation.ValidUntil, pins("statusRequest statusResponse wrongCallerRefused peerWithdrawal scopeValidation reservationRecovery exclusiveStream")}
	}
	p.CredentialSHA256 = write(p.CredentialFile, domain+"/site-v3", e)
	data, er := deployment.Read(p.CredentialFile)
	must(t, er)
	assert(t, new(approvalSnapshot).signed(p.CredentialFile, domain+"/site-v3", data, e.ReviewKeys, reviewers))
	var v enrollment
	must(t, transport.Decode(data, &v))
	data, er = deployment.Read(e.ReleaseFile)
	must(t, er)
	var rs release
	must(t, transport.Decode(data, &rs))
	assert(t, new(approvalSnapshot).signed(e.ReleaseFile, releaseVersion, data, map[string]string{"release": e.ReleaseKey, "commissioning": e.ReviewKeys["commissioning"]}, []string{"release", "commissioning"}))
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
	var static approvalSnapshot
	doc, _, err := static.load(p, "pat")
	must(t, err)
	assert(t, doc.Arm == "A" && doc.Activation.ValidUntil == b.Activation.ValidUntil)
	assert(t, len(static.files) == 15 && static.sameFiles())
	g := Grant{Staged: static.observedMS - 1, Expires: static.expiresMS + 1}
	assert(t, !static.active(g, static.observedMS-1) && static.active(g, static.observedMS))
	assert(t, static.active(g, static.expiresMS-1) && !static.active(g, static.expiresMS))
	g.Staged, g.Expires = static.observedMS+1, static.expiresMS-1
	assert(t, !static.active(g, g.Staged-1) && static.active(g, g.Staged))
	assert(t, static.active(g, g.Expires-1) && !static.active(g, g.Expires))
	for _, target := range static.files {
		path := target.path
		before, err := os.ReadFile(path)
		must(t, err)
		// A same-length atomic replacement must fail even when metadata
		// including the original mtime is restored.
		info, err := os.Stat(path)
		must(t, err)
		altered := append([]byte(nil), before...)
		altered[len(altered)-1] ^= 1
		tmp := path + ".next"
		must(t, os.WriteFile(tmp, altered, 0600))
		must(t, os.Chtimes(tmp, info.ModTime(), info.ModTime()))
		must(t, os.Rename(tmp, path))
		if static.sameFiles() {
			t.Fatalf("accepted altered %s", filepath.Base(path))
		}
		must(t, os.WriteFile(path, before, 0600))
		must(t, os.Chmod(path, 0666))
		if static.sameFiles() {
			t.Fatalf("accepted writable %s", filepath.Base(path))
		}
		must(t, os.Chmod(path, 0600))
	}
	assert(t, static.sameFiles())
	for _, arm := range []string{"A", "B"} {
		originalArm := e.Qualification[arm]
		shorter := originalArm
		shorter.Expires -= 90
		e.Qualification[arm] = shorter
		p.CredentialSHA256 = write(p.CredentialFile, domain+"/site-v3", e)
		assert(t, !static.sameFiles())
		var narrowed approvalSnapshot
		runtime, _, err := narrowed.load(p, "pat")
		must(t, err)
		if runtime.Arm != "A" || runtime.Activation.ValidUntil != shorter.Expires || narrowed.expiresMS != shorter.Expires*1000 {
			t.Fatalf("runtime exceeded qualification of arm %s", arm)
		}
		e.Qualification[arm] = originalArm
	}
	original := e.Qualification["A"]
	for _, invalid := range []string{"missing", "expired", "reused", "stream", "family", "arm", "mixed"} {
		bad := original
		switch invalid {
		case "missing":
			bad.Evidence = nil
		case "expired":
			bad.Expires = time.Now().Unix()
		case "reused":
			bad.Evidence = e.Qualification["B"].Evidence
		case "stream":
			bad.Stream = uid()
		case "family":
			bad.Family = "machine"
		case "arm":
			bad.Boundary = e.BoundaryHashes["B"]
		case "mixed":
			e.Duties["machine"] = e.Duties["pat"]
		}
		e.Qualification["A"] = bad
		p.CredentialSHA256 = write(p.CredentialFile, domain+"/site-v3", e)
		_, _, err = loadEnrollment(p, "pat")
		assert(t, err != nil)
		delete(e.Duties, "machine")
	}
	e.Qualification["A"] = original
	p.CredentialSHA256 = write(p.CredentialFile, domain+"/site-v3", e)
	_, _, err = loadEnrollment(p, "pat")
	must(t, err)
	_, _, err = loadEnrollment(p, "unknown")
	assert(t, err != nil)
	p.MinimumEpoch = 2
	_, _, err = loadEnrollment(p, "pat")
	assert(t, err != nil)
	p.MinimumEpoch = 1
	must(t, os.WriteFile(e.Boundaries["B"]+".credential-reviewer-b.sig", random(), 0600))
	_, _, err = loadEnrollment(p, "pat")
	assert(t, err != nil)

	// A setup qualification alone is never a bearer for its successor.
	// Each family and arm has independent evidence and distinct scope pins.
	delete(b.Activation.Scopes, "pat")
	delete(e.Duties, "pat")
	b.Policy["machineEnrollment"], b.Policy["setupEnrollment"], b.Policy["patAuthentication"] = true, true, false
	b.Activation.Gates = pins("N1 N2 N4")
	e.Qualification = map[string]qualification{}
	setup, machine := uid(), uid()
	e.Duties["setup"] = reference{Arm: "A", File: filepath.Join(root, "setup.json"), Digest: key(), Credential: setup, Partner: machine}
	e.Duties["machine"] = reference{Arm: "A", File: filepath.Join(root, "machine.json"), Digest: key(), Credential: machine, Partner: setup}
	for _, arm := range []string{"A", "B"} {
		b.Arm = arm
		for f := range e.Duties {
			r := families[f]
			b.Activation.Scopes[f] = scope{f, issuerPath, r.Port, audience, r.Actions, 5, 5, key(), key(), key(), key(), key(), key(), key(), key(), 2, acct}
		}
		e.BoundaryHashes[arm] = write(e.Boundaries[arm], boundaryVersion, b)
		for f := range e.Duties {
			e.Qualification[arm+"/"+f] = qualification{f, e.BoundaryHashes[arm], p.CLIStream, 1, time.Now().Unix() - 1, b.Activation.ValidUntil, pins("statusRequest statusResponse wrongCallerRefused peerWithdrawal scopeValidation reservationRecovery exclusiveStream")}
		}
	}
	short := e.Qualification["B/machine"]
	short.Expires -= 90
	e.Qualification["B/machine"] = short
	p.CredentialSHA256 = write(p.CredentialFile, domain+"/site-v3", e)
	p.Version, p.DashboardStream, p.PublicSHA256, p.MinimumKeyset = 2, uid(), key(), key()
	deploymentPath := filepath.Join(root, "deployment.json")
	data, err = json.Marshal(p)
	must(t, err)
	must(t, os.WriteFile(deploymentPath, data, 0600))
	for f, r := range e.Duties {
		must(t, ReviewEnrollment(deploymentPath, f))
		bound, ref, err := loadEnrollment(p, f)
		must(t, err)
		assert(t, bound.Activation.ValidUntil == short.Expires && ref == r)
		assert(t, ref.matches(Grant{ID: r.Credential, Link: r.Partner}))
		assert(t, !ref.matches(Grant{ID: uid(), Link: r.Partner}) && !ref.matches(Grant{ID: r.Credential, Link: uid()}))
	}
	assert(t, ReviewEnrollment(deploymentPath, "pat") != nil)
	invalidPair := func() {
		t.Helper()
		p.CredentialSHA256 = write(p.CredentialFile, domain+"/site-v3", e)
		for _, f := range []string{"machine", "setup"} {
			_, _, err := loadEnrollment(p, f)
			assert(t, err != nil)
		}
	}
	approved := e.Duties["machine"]
	for _, what := range []string{"arm", "handoff", "reused", "duplicate", "file"} {
		bad := approved
		switch what {
		case "arm":
			bad.Arm = "B"
		case "handoff":
			bad.Partner = uid()
		case "reused":
			bad.Digest = e.Duties["setup"].Digest
		case "duplicate":
			bad.Credential = setup
		case "file":
			bad.File = e.Duties["setup"].File
		}
		e.Duties["machine"] = bad
		invalidPair()
	}
	e.Duties["machine"] = approved
	for _, what := range []string{"expired", "shared", "transferred", "missing", "gate", "stream"} {
		q := short
		switch what {
		case "expired":
			q.Expires = time.Now().Unix()
		case "shared":
			q.Evidence = e.Qualification["A/setup"].Evidence
		case "transferred":
			q.Family = "setup"
		case "missing":
			q.Evidence = nil
		case "gate":
			q.Evidence = pins("statusRequest statusResponse wrongCallerRefused peerWithdrawal scopeValidation reservationRecovery exclusiveStream")
			q.Evidence["exclusiveStream"] = b.Activation.Gates["N4"]
		case "stream":
			q.Stream = uid()
		}
		e.Qualification["B/machine"] = q
		invalidPair()
	}
	delete(e.Qualification, "B/machine")
	invalidPair()
	e.Qualification["B/machine"] = short
	delete(b.Activation.Gates, "N4")
	e.BoundaryHashes["B"] = write(e.Boundaries["B"], boundaryVersion, b)
	for _, f := range []string{"setup", "machine"} {
		q := e.Qualification["B/"+f]
		q.Boundary = e.BoundaryHashes["B"]
		e.Qualification["B/"+f] = q
	}
	invalidPair()
}
