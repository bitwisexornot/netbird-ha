// activation.go|management/server/workload/activation.go|rev 4.0.0
package workload

import (
	"crypto/ed25519"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"github.com/netbirdio/netbird/management/server/deployment"
	"github.com/netbirdio/netbird/management/server/issuerstate/transport"
)

const (
	releaseVersion  = "wave.racks.peer-release.v1"
	boundaryVersion = "wave.racks.integration-boundary.v2"
	oldArchive      = "8246bf2a466be37c51e7604672b741d2d4b69af6cf2b4441abb078e085022406"
)

var reviewers = []string{"migration", "credential-reviewer-a", "credential-reviewer-b"}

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
	Contract   string            `json:"contract"`
	Pair       string            `json:"pair"`
	Arm        string            `json:"arm"`
	Generation string            `json:"generation"`
	Revision   int64             `json:"revision"`
	Files      map[string]string `json:"files"`
	Policy     map[string]any    `json:"policy"`
	Issuer     map[string]string `json:"wave"`
	Evidence   map[string]string `json:"evidence"`
	Migration  struct {
		Plan     string `json:"planSha256"`
		Reviewed string `json:"reviewedSha256"`
		Owner    string `json:"signer"`
	} `json:"migration"`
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
	if len(a.Scopes) != 1 || q.Family == "" || a.Scopes[q.Family].Family != q.Family || q.Boundary != hash ||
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
	Arm    string `json:"arm"`
	File   string `json:"file"`
	Digest string `json:"sha256"`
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
	if _, setup := a.Scopes["setup"]; setup && a.Scopes["machine"].Family != "machine" {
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
	return validSet(a.Gates, gates)
}
func (b boundary) check(p deployment.Profile, arm, archive string, seen map[string]bool) bool {
	if b.Contract != boundaryVersion || !opaque(b.Pair) || b.Arm != arm || !id(b.Generation) || b.Revision <= 0 ||
		!pin(b.Release) || !pin(b.Archive) || b.Archive == oldArchive || b.Archive != archive || !pin(b.Migration.Plan) || b.Migration.Plan != b.Migration.Reviewed ||
		!id(b.Migration.Owner) || !b.Activation.check(p, seen, time.Now().Unix()) {
		return false
	}
	if !validSet(b.Files, []string{"identity.json", "dashboard.json", "portalguard.json", "traefik.yml", "traefik.routes.yml"}) ||
		!validSet(b.Evidence, []string{"managementBinary", "managementConfiguration", "portalguardBinary", "proxyBinary", "nativeClient", "authenticationRefusals", "nativeRenewal", "browserRefusals", "privateProxyDecisions", "managementPreflight", "eventsPreflight", "dashboardProfile", "cliProfile"}) ||
		b.Evidence["managementPreflight"] == b.Evidence["eventsPreflight"] {
		return false
	}
	if len(b.Issuer) != 11 || b.Issuer["issuer"] != p.Issuer || b.Issuer["orgId"] != p.OrganizationID || b.Issuer["tenant"] != p.Tenant ||
		b.Issuer["cliAudience"] != audience || b.Issuer["dashboardAudience"] != "netbird-dashboard" {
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
		"workloadCredentials": "service-identity-only", "nativeRenewal": "fresh-interactive", "browserSSH": false, "browserRDP": false, "browserVNC": false,
		"interactiveProxy": false, "privateProxy": "live-management-per-request", "reuseDecision": false, "decisionTimeoutSeconds": float64(5)}
	return reflect.DeepEqual(b.Policy, expected)
}

func compatible(a, b boundary) bool {
	if a.Release != b.Release || a.Pair != b.Pair || a.Revision != b.Revision || a.Generation != b.Generation || a.Migration != b.Migration || a.Files["identity.json"] != b.Files["identity.json"] ||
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

func signed(path, domain string, b []byte, keys map[string]string, owners []string) bool {
	seen := map[string]bool{}
	if len(keys) != len(owners) {
		return false
	}
	for _, owner := range owners {
		pub := bytes64(keys[owner], 32)
		sig, err := deployment.Read(path + "." + owner + ".sig")
		if pub == nil || seen[keys[owner]] || err != nil || !ed25519.Verify(pub, append([]byte(domain+"/"+owner+"\x00"), b...), sig) {
			return false
		}
		seen[keys[owner]] = true
	}
	return true
}
func loadEnrollment(p deployment.Profile, family string) (boundary, reference, error) {
	var e enrollment
	data, err := deployment.Read(p.CredentialFile)
	if err != nil || digest(data) != p.CredentialSHA256 || transport.Decode(data, &e) != nil || e.Version != 3 || len(e.Qualification) != 2 || len(e.Duties) != 1 ||
		len(e.Boundaries) != 2 || len(e.BoundaryHashes) != 2 || !signed(p.CredentialFile, domain+"/site-v3", data, e.ReviewKeys, reviewers) {
		return boundary{}, reference{}, errDenied
	}
	var accepted release
	releaseData, er := deployment.Read(e.ReleaseFile)
	if er != nil || transport.Decode(releaseData, &accepted) != nil || !signed(e.ReleaseFile, releaseVersion, releaseData,
		map[string]string{"release": e.ReleaseKey, "migration": e.ReviewKeys["migration"]}, []string{"release", "migration"}) {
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
		if err != nil || digest(body) != e.BoundaryHashes[arm] || !signed(path, boundaryVersion, body, e.ReviewKeys, reviewers) ||
			transport.Decode(body, &doc) != nil || !doc.check(p, arm, e.Archive, seen) || doc.Release != digest(releaseData) || !accepted.matches(doc) ||
			!e.Qualification[arm].valid(doc, e.BoundaryHashes[arm], seen, time.Now().Unix()) {
			return boundary{}, reference{}, errDenied
		}
		arms[arm] = doc
	}
	if !compatible(arms["A"], arms["B"]) || len(e.Duties) != len(arms["A"].Activation.Scopes) {
		return boundary{}, reference{}, errDenied
	}
	for f, r := range e.Duties {
		if !pin(r.Digest) || r.File == "" || seen[r.Digest] || arms[r.Arm].Activation.Scopes[f].Family != f || f == "" {
			return boundary{}, reference{}, errDenied
		}
		seen[r.Digest] = true
	}
	ref, ok := e.Duties[family]
	if !ok {
		return boundary{}, reference{}, errDenied
	}
	// Both independent approvals constrain every downstream deadline, even
	// when only the other arm has the shorter qualification. Narrow the
	// runtime copy after checking the original signed bytes for both arms.
	selected := arms[ref.Arm]
	selected.Activation.ValidUntil = min(selected.Activation.ValidUntil, e.Qualification["A"].Expires, e.Qualification["B"].Expires)
	if selected.Activation.ValidUntil <= time.Now().Unix() {
		return boundary{}, reference{}, errDenied
	}
	return selected, ref, nil
}

// Canonical rights bytes are part of the signed local approval packet.
func rightsDigest(g Grant) string { b, _ := json.Marshal(g.Rights); return digest(b) }
