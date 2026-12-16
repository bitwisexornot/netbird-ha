// rotation.go|management/server/resourcegate/rotation.go|rev 2.1.0
package resourcegate

import (
	"math"
	"path/filepath"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

// Use the same policy, replica and custody checks for admission and rotation.
// The offline reviewer sees only the signed public assignments. No signing
// seed or local arm selector is required on the review host.
func readSigningProfile(d deployment.Profile, atMS int64) (signingProfile, error) {
	raw, err := deployment.Read(d.ResourceFile)
	var cfg signingProfile
	if err != nil || deployment.SHA(raw) != d.ResourceSHA256 || transport.Decode(raw, &cfg) != nil || cfg.Version != 2 || len(cfg.Entries) == 0 || len(cfg.Entries) > 256 {
		return signingProfile{}, ErrDenied
	}
	split := cfg.ArmFile != ""
	if split && (!filepath.IsAbs(cfg.ArmFile) || filepath.Clean(cfg.ArmFile) != cfg.ArmFile) {
		return signingProfile{}, ErrDenied
	}
	policies := make([]Policy, 0, len(cfg.Entries))
	seeds := map[string]bool{}
	arms := map[string]bool{}
	for _, entry := range cfg.Entries {
		p := entry.Policy
		if p.Deployment != d.DeploymentID || p.Org != d.OrganizationID || p.Issuer != d.Issuer ||
			!filepath.IsAbs(entry.SeedFile) || filepath.Clean(entry.SeedFile) != entry.SeedFile || seeds[entry.SeedFile] ||
			(!split && entry.Arm != "") || (split && entry.Arm != "A" && entry.Arm != "B") {
			return signingProfile{}, ErrDenied
		}
		seeds[entry.SeedFile] = true
		arms[entry.Arm] = true
		policies = append(policies, p)
	}
	if !validSetAt(policies, atMS) || split && len(arms) != 2 {
		return signingProfile{}, ErrDenied
	}
	return cfg, nil
}

// RotationResources projects the digest-pinned public enrollment for a fenced
// transition. A zero cutoff is reserved for reading historical assignments.
// The proposed policy must remain valid beyond the transition window.
func RotationResources(d deployment.Profile, expires int64) ([]deployment.RotationResource, error) {
	if expires < 0 || expires > math.MaxInt64/1000 {
		return nil, ErrDenied
	}
	cfg, e := readSigningProfile(d, expires*1000)
	if e != nil {
		return nil, e
	}
	var result []deployment.RotationResource
	for _, entry := range cfg.Entries {
		p := entry.Policy
		if p.Integrated() {
			result = append(result, deployment.RotationResource{Resource: p.Resource, Audience: p.Audience, Stream: p.Stream, Epoch: p.Epoch})
		}
	}
	return result, nil
}
