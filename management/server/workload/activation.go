// activation.go|management/server/workload/activation.go|rev 4.2.0
package workload

import (
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

const (
	releaseVersion  = "netbranch.release"
	boundaryVersion = "netbranch.deployment"
)

var reviewers = []string{"commissioning", "credential-reviewer-a", "credential-reviewer-b"}

type scope struct {
	Family          string   `json:"credential_type"`
	Endpoint        string   `json:"endpoint"`
	Port            int      `json:"port"`
	Audience        string   `json:"audience"`
	Actions         []string `json:"actions"`
	ProofSeconds    int64    `json:"proof_seconds"`
	DecisionSeconds int64    `json:"decision_seconds"`
	Signer          string   `json:"management_key_sha256"`
	Client          string   `json:"management_leaf_sha256"`
	Server          string   `json:"service_leaf_sha256"`
	Response        string   `json:"response_key_sha256"`
	Login           string   `json:"database_login_sha256"`
	Grant           string   `json:"grant_sha256"`
	Policy          string   `json:"policy_sha256"`
	Denial          string   `json:"route_denial_sha256"`
	Revision        int64    `json:"enrollment_revision"`
	Account         string   `json:"account_id"`
}
type activation struct {
	Protocol   string            `json:"protocol"`
	Deployment string            `json:"deployment_id"`
	Stream     string            `json:"stream_id"`
	Epoch      int64             `json:"epoch"`
	ValidUntil int64             `json:"valid_until"`
	Scopes     map[string]scope  `json:"scopes"`
	Gates      map[string]string `json:"gates"`
}
type boundary struct {
	Contract      string            `json:"contract"`
	Pair          string            `json:"pair"`
	Arm           string            `json:"arm"`
	Generation    string            `json:"generation"`
	Revision      int64             `json:"revision"`
	Files         map[string]string `json:"files"`
	Policy        map[string]any    `json:"policy"`
	Issuer        map[string]string `json:"issuer"`
	Evidence      map[string]string `json:"evidence"`
	Commissioning struct {
		Plan     string `json:"planSha256"`
		Reviewed string `json:"reviewedSha256"`
		Owner    string `json:"signer"`
	} `json:"commissioning"`
	Archive    string     `json:"forkArchiveSha256"`
	Release    string     `json:"releasePolicySha256"`
	Activation activation `json:"activation"`
}
type release struct {
	Contract   string `json:"contract"`
	Pair       string `json:"pair"`
	Generation string `json:"generation"`
	Revision   int64  `json:"revision"`
	Expires    int64  `json:"expires"`
	Archive    string `json:"forkArchiveSha256"`
	Binary     string `json:"managementBinary"`
	Portal     string `json:"portalguardBinary"`
	Proxy      string `json:"proxyBinary"`
	Client     string `json:"nativeClient"`
}

func (r release) matches(doc boundary) bool {
	return r.Contract == releaseVersion && r.Pair == doc.Pair && r.Generation == doc.Generation && r.Revision == doc.Revision &&
		r.Expires > time.Now().Unix() && r.Expires >= doc.Activation.ValidUntil &&
		r.Archive == doc.Archive && r.Binary == doc.Evidence["managementBinary"] && r.Portal == doc.Evidence["portalguardBinary"] &&
		r.Proxy == doc.Evidence["proxyBinary"] && r.Client == doc.Evidence["nativeClient"]
}

// Each arm attests the exact reviewed boundary and the retained artifacts
// for a single family. The site signature covers these commitments too.
type qualification struct {
	Family   string            `json:"family"`
	Boundary string            `json:"boundarySHA256"`
	Stream   string            `json:"streamID"`
	Epoch    int64             `json:"epoch"`
	Observed int64             `json:"observed"`
	Expires  int64             `json:"expires"`
	Evidence map[string]string `json:"evidence"`
}

func (q qualification) valid(b boundary, hash string, seen map[string]bool, now int64) bool {
	a := b.Activation
	if q.Family == "" || a.Scopes[q.Family].Family != q.Family || q.Boundary != hash ||
		q.Stream != a.Stream || q.Epoch != a.Epoch || q.Observed <= 0 || q.Observed > now || q.Expires <= now ||
		q.Expires > a.ValidUntil || q.Expires-q.Observed > 86400 ||
		!validSet(q.Evidence, []string{"statusRequest", "statusResponse", "wrongCallerRefused", "peerWithdrawal", "scopeValidation", "reservationRecovery", "exclusiveStream"}) {
		return false
	}
	for _, h := range q.Evidence {
		if seen[h] || h == hash || h == a.Gates[families[q.Family].Gate] {
			return false
		}
		seen[h] = true
	}
	return true
}

type enrollment struct {
	Qualification  map[string]qualification `json:"qualification"`
	ReleaseFile    string                   `json:"releaseFile"`
	ReleaseKey     string                   `json:"releaseKey"`
	Version        int                      `json:"version"`
	Archive        string                   `json:"archiveSHA256"`
	ReviewKeys     map[string]string        `json:"reviewKeys"`
	Boundaries     map[string]string        `json:"boundaries"`
	BoundaryHashes map[string]string        `json:"boundarySHA256"`
	Duties         map[string]reference     `json:"duties"`
}
type reference struct {
	Arm        string `json:"arm"`
	File       string `json:"file"`
	Digest     string `json:"sha256"`
	Credential string `json:"credentialID,omitempty"`
	Partner    string `json:"partnerID,omitempty"`
}

// Only a reciprocal setup and its designated successor may share a site
// approval. They do not share duty files, execution keys or listeners.
func (e enrollment) validDuties() bool {
	if len(e.Qualification) != 2*len(e.Duties) {
		return false
	}
	for _, ref := range e.Duties {
		if !pin(ref.Digest) || (ref.Arm != "A" && ref.Arm != "B") ||
			!filepath.IsAbs(ref.File) || filepath.Clean(ref.File) != ref.File {
			return false
		}
	}
	switch len(e.Duties) {
	case 1:
		for f, r := range e.Duties {
			return (f == "machine" || f == "pat") && r.Credential == "" && r.Partner == ""
		}
	case 2:
		s, m := e.Duties["setup"], e.Duties["machine"]
		return id(s.Credential) && id(m.Credential) && s.Credential != m.Credential &&
			s.Partner == m.Credential && m.Partner == s.Credential && s.Arm == m.Arm &&
			s.Digest != m.Digest && s.File != m.File
	}
	return false
}

func (r reference) matches(g Grant) bool {
	return r.Partner == g.Link && (r.Credential == "" || r.Credential == g.ID)
}

func validSet(pins map[string]string, want []string) bool {
	if len(pins) != len(want) {
		return false
	}
	for _, k := range want {
		if !pin(pins[k]) {
			return false
		}
	}
	return true
}

func (a activation) check(p deployment.Profile, seen map[string]bool, now int64) bool {
	if a.Protocol != protocol || a.Deployment != p.DeploymentID || a.Stream != p.CLIStream || a.Epoch < 1 || a.Epoch < p.MinimumEpoch ||
		a.ValidUntil <= now || a.ValidUntil > 253402300799 || len(a.Scopes) == 0 {
		return false
	}
	var gates []string
	if len(a.Scopes) > 1 {
		gates = append(gates, "N4")
	}
	if setup, ok := a.Scopes["setup"]; ok && (a.Scopes["machine"].Family != "machine" || a.Scopes["machine"].Account != setup.Account) {
		return false
	}
	local := map[string]bool{}
	for name, v := range a.Scopes {
		rules, ok := families[name]
		if !ok || v.Family != name || v.Endpoint != issuerPath || v.Port != rules.Port || v.Audience != audience || !slices.Equal(v.Actions, rules.Actions) ||
			!id(v.Account) || v.Revision < 1 || v.ProofSeconds < 1 || v.ProofSeconds > 5 || v.DecisionSeconds < 1 || v.DecisionSeconds > 5 {
			return false
		}
		for _, v := range []string{v.Signer, v.Client, v.Server, v.Response, v.Login, v.Grant, v.Policy} {
			if !pin(v) || seen[v] || local[v] {
				return false
			}
			seen[v] = true
			local[v] = true
		}
		if !pin(v.Denial) || local[v.Denial] {
			return false
		}
		local[v.Denial] = true
		gates = append(gates, rules.Gate)
	}
	for _, key := range a.Gates {
		if local[key] || seen[key] {
			return false
		}
		local[key] = true
	}
	return validSet(a.Gates, gates)
}
func (b boundary) check(p deployment.Profile, arm, archive string, seen map[string]bool) bool {
	if b.Contract != boundaryVersion || !opaque(b.Pair) || b.Arm != arm || !id(b.Generation) || b.Revision <= 0 ||
		!pin(b.Release) || !pin(b.Archive) || b.Archive != archive || !pin(b.Commissioning.Plan) || b.Commissioning.Plan != b.Commissioning.Reviewed ||
		!id(b.Commissioning.Owner) || !b.Activation.check(p, seen, time.Now().Unix()) {
		return false
	}
	if !validSet(b.Files, []string{"identity.json", "dashboard.json", "portalguard.json", "traefik.yml", "traefik.routes.yml"}) ||
		!validSet(b.Evidence, []string{"managementBinary", "managementConfiguration", "portalguardBinary", "proxyBinary", "nativeClient", "authenticationRefusals", "nativeRenewal", "browserRefusals", "privateProxyDecisions", "managementPreflight", "eventsPreflight", "dashboardProfile", "cliProfile"}) ||
		b.Evidence["managementPreflight"] == b.Evidence["eventsPreflight"] {
		return false
	}
	if len(b.Issuer) != 11 || b.Issuer["issuer"] != p.Issuer || b.Issuer["orgId"] != p.OrganizationID || b.Issuer["tenant"] != p.Tenant ||
		b.Issuer["cliAudience"] != audience || b.Issuer["dashboardAudience"] != "netbranch-dashboard" {
		return false
	}
	if !unique(b.Issuer["clientOrigin"], b.Issuer["dashboardOrigin"]) {
		return false
	}
	for _, suffix := range []string{"Address", "LeafSha256"} {
		cli, web := b.Issuer["cli"+suffix], b.Issuer["dashboard"+suffix]
		if !unique(cli, web) || (suffix == "LeafSha256" && (!pin(cli) || !pin(web))) {
			return false
		}
	}
	has := func(f string) bool { return b.Activation.Scopes[f].Family == f }
	expected := map[string]any{"authentication": "user-only", "machineEnrollment": has("machine"), "setupEnrollment": has("setup"), "patAuthentication": has("pat"),
		"workloadCredentials": "service-identity-only", "nativeRenewal": "fresh-interactive", "browserSSH": true, "browserRDP": false, "browserVNC": true,
		"interactiveProxy": false, "privateProxy": "live-management-per-request", "reuseDecision": false, "decisionTimeoutSeconds": float64(5)}
	return reflect.DeepEqual(b.Policy, expected)
}

func compatible(a, b boundary) bool {
	if a.Release != b.Release || a.Pair != b.Pair || a.Revision != b.Revision || a.Generation != b.Generation || a.Commissioning != b.Commissioning || a.Files["identity.json"] != b.Files["identity.json"] ||
		!reflect.DeepEqual(a.Policy, b.Policy) || a.Activation.Epoch != b.Activation.Epoch || a.Activation.ValidUntil != b.Activation.ValidUntil ||
		!reflect.DeepEqual(a.Activation.Gates, b.Activation.Gates) {
		return false
	}
	for f, row := range a.Activation.Scopes {
		peer := b.Activation.Scopes[f]
		if row.Revision != peer.Revision || row.Account != peer.Account || row.ProofSeconds != peer.ProofSeconds || row.DecisionSeconds != peer.DecisionSeconds {
			return false
		}
	}
	return true
}

// approvalSnapshot holds only static commitments. It is published once, after
// verification of both arms. Every gate still checks protected files, time,
// the placement witness, database ownership and the live authorization state.
type approvalSnapshot struct {
	files                 []approvalFile
	observedMS, expiresMS int64
}
type approvalFile struct {
	path, digest string
}

func (a *approvalSnapshot) signed(path, domain string, b []byte, keys map[string]string, owners []string) bool {
	seen := map[string]bool{}
	if len(keys) != len(owners) {
		return false
	}
	for _, owner := range owners {
		pub := bytes64(keys[owner], 32)
		sigPath := path + "." + owner + ".sig"
		sig, err := deployment.Read(sigPath)
		if pub == nil || seen[keys[owner]] || err != nil || !ed25519.Verify(pub, append([]byte(domain+"/"+owner+"\x00"), b...), sig) {
			return false
		}
		// Pin the actual verified bytes, never a subsequent read of this path.
		a.files = append(a.files, approvalFile{sigPath, digest(sig)})
		seen[keys[owner]] = true
	}
	a.files = append(a.files, approvalFile{path, digest(b)})
	return true
}

func (a approvalSnapshot) sameFiles() bool {
	if len(a.files) == 0 {
		return false
	}
	for _, f := range a.files {
		b, err := deployment.Read(f.path)
		if err != nil || digest(b) != f.digest {
			return false
		}
	}
	return true
}

func (a approvalSnapshot) active(g Grant, now int64) bool {
	return a.observedMS > 0 && now >= max(a.observedMS, g.Staged) && now < min(a.expiresMS, g.Expires)
}

func loadEnrollment(p deployment.Profile, family string) (boundary, reference, error) {
	return new(approvalSnapshot).load(p, family)
}

func (dst *approvalSnapshot) load(p deployment.Profile, family string) (boundary, reference, error) {
	var approved approvalSnapshot
	var e enrollment
	data, err := deployment.Read(p.CredentialFile)
	if err != nil || digest(data) != p.CredentialSHA256 || transport.Decode(data, &e) != nil || e.Version != 3 || !e.validDuties() ||
		len(e.Boundaries) != 2 || len(e.BoundaryHashes) != 2 || !approved.signed(p.CredentialFile, domain+"/site-v3", data, e.ReviewKeys, reviewers) {
		return boundary{}, reference{}, errDenied
	}
	var accepted release
	releaseData, er := deployment.Read(e.ReleaseFile)
	if er != nil || transport.Decode(releaseData, &accepted) != nil || !approved.signed(e.ReleaseFile, releaseVersion, releaseData,
		map[string]string{"release": e.ReleaseKey, "commissioning": e.ReviewKeys["commissioning"]}, []string{"release", "commissioning"}) {
		return boundary{}, reference{}, errDenied
	}
	arms := map[string]boundary{}
	seen := map[string]bool{digest(bytes64(e.ReleaseKey, 32)): true}
	for _, key := range e.ReviewKeys {
		if key == e.ReleaseKey {
			return boundary{}, reference{}, errDenied
		}
		seen[digest(bytes64(key, 32))] = true
	}
	for _, arm := range []string{"A", "B"} {
		path := e.Boundaries[arm]
		body, err := deployment.Read(path)
		var doc boundary
		if err != nil || digest(body) != e.BoundaryHashes[arm] || !approved.signed(path, boundaryVersion, body, e.ReviewKeys, reviewers) ||
			transport.Decode(body, &doc) != nil || !doc.check(p, arm, e.Archive, seen) || doc.Release != digest(releaseData) || !accepted.matches(doc) || len(doc.Activation.Scopes) != len(e.Duties) {
			return boundary{}, reference{}, errDenied
		}
		arms[arm] = doc
	}
	if !compatible(arms["A"], arms["B"]) {
		return boundary{}, reference{}, errDenied
	}
	ref, ok := e.Duties[family]
	if !ok {
		return boundary{}, reference{}, errDenied
	}
	// Validate the complete signed evidence matrix, including the other
	// family and arm, before narrowing the selected runtime deadline.
	selected := arms[ref.Arm]
	until := selected.Activation.ValidUntil
	for _, h := range selected.Activation.Gates {
		seen[h] = true
	}
	for _, h := range e.BoundaryHashes {
		seen[h] = true
	}
	for f, r := range e.Duties {
		if seen[r.Digest] {
			return boundary{}, reference{}, errDenied
		}
		seen[r.Digest] = true
		for arm, doc := range arms {
			key := arm
			if len(e.Duties) == 2 {
				key += "/" + f
			}
			q := e.Qualification[key]
			if q.Family != f || !q.valid(doc, e.BoundaryHashes[arm], seen, time.Now().Unix()) {
				return boundary{}, reference{}, errDenied
			}
			approved.observedMS = max(approved.observedMS, q.Observed*1000)
			until = min(until, q.Expires)
		}
	}
	selected.Activation.ValidUntil = until
	approved.expiresMS = until * 1000
	now := time.Now().UnixMilli()
	if now < approved.observedMS || now >= approved.expiresMS {
		return boundary{}, reference{}, errDenied
	}
	*dst = approved
	return selected, ref, nil
}

// ReviewEnrollment checks the exact deployment bytes and signed approvals
// during native installation. It opens no listener, secrets or database.
func ReviewEnrollment(path, family string) error {
	p, err := deployment.Load(path)
	if err != nil || p.CredentialFile == "" {
		return errDenied
	}
	_, _, err = loadEnrollment(p, family)
	return err
}

// Canonical rights bytes are part of the signed local approval packet.
func rightsDigest(g Grant) string { b, _ := json.Marshal(g.Rights); return digest(b) }
