// profile.go|management/server/deployment/profile.go|rev 3.0.0

// Package deployment binds reviewed installations to immutable, local inputs.
package deployment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	nbjwt "github.com/netbirdio/netbird/shared/auth/jwt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var ErrInvalid = errors.New("deployment profile or protected input rejected")

type Profile struct {
	Version          int    `json:"version"`
	DeploymentID     string `json:"deploymentID"`
	OrganizationID   string `json:"organizationID"`
	Tenant           string `json:"tenant"`
	Issuer           string `json:"issuer"`
	PublicSHA256     string `json:"publicSHA256"`
	DashboardStream  string `json:"dashboardStream"`
	CLIStream        string `json:"cliStream"`
	MinimumEpoch     int64  `json:"minimumEpoch"`
	MinimumKeyset    string `json:"minimumKeyset"`
	AdmissionWaitMS  int    `json:"admissionWaitMS"`
	EndpointPolicy   uint32 `json:"endpointPolicy,omitempty"`
	Generation       int64  `json:"generation,omitempty"`
	MCPSHA256        string `json:"mcpSHA256,omitempty"`
	MCPEpoch         int64  `json:"mcpEpoch,omitempty"`
	ResourceFile     string `json:"resourceFile,omitempty"`
	ResourceSHA256   string `json:"resourceSHA256,omitempty"`
	CredentialFile   string `json:"credentialFile,omitempty"`
	CredentialSHA256 string `json:"credentialSHA256,omitempty"`
	PlacementFile    string `json:"placementFile,omitempty"`
	PlacementSHA256  string `json:"placementSHA256,omitempty"`
	PlacementWitness string `json:"placementWitness,omitempty"`
	Digest           string `json:"-"`
}

func SHA(v []byte) string { h := sha256.Sum256(v); return hex.EncodeToString(h[:]) }
func ValidHash(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && s == strings.ToLower(s) && s != strings.Repeat("0", 64)
}
func ID(s string) bool { id, e := uuid.Parse(s); return e == nil && id != uuid.Nil && id.String() == s }

// Read protects all file inputs, including those referenced by another file.
// Directory ownership is administrative. A sticky system temporary ancestor is
// allowed only above a private, non-writable child directory.
func Read(path string) ([]byte, error) { return read(path, false, 1<<20) }

// ReadSecret allows the actual service UID to own its own key material,
// never a public policy. No other UID may read or replace these files.
func ReadSecret(path string) ([]byte, error) { return read(path, true, 1<<20) }

// ReadReport accepts the same upper bound as the offline review ceremony.
func ReadReport(path string) ([]byte, error) { return read(path, false, 16<<20) }

func read(path string, secret bool, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrInvalid
	}
	for d := filepath.Dir(path); ; d = filepath.Dir(d) {
		i, err := os.Lstat(d)
		if err != nil || !i.IsDir() || !owned(i, false, secret) || i.Mode().Perm()&0022 != 0 && (i.Mode()&os.ModeSticky == 0 || d == filepath.Dir(path)) {
			return nil, ErrInvalid
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	i, err := os.Lstat(path)
	if err != nil || !i.Mode().IsRegular() || !owned(i, true, secret) || secret && i.Mode().Perm()&0077 != 0 || i.Mode().Perm()&0137 != 0 || i.Size() < 1 || i.Size() > limit {
		return nil, ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrInvalid
	}
	defer f.Close()
	j, err := f.Stat()
	if err != nil || !os.SameFile(i, j) || i.Mode() != j.Mode() || !owned(j, true, secret) {
		return nil, ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != i.Size() {
		return nil, ErrInvalid
	}
	return data, nil
}

// Decode also refuses case aliases and nulls in the top-level contract.
func Decode(raw []byte, dst any) error {
	if nbjwt.DecodeConfigJSON(bytes.NewReader(raw), dst) != nil {
		return ErrInvalid
	}
	var input, canonical map[string]json.RawMessage
	normalized, err := json.Marshal(dst)
	if err != nil || json.Unmarshal(raw, &input) != nil || json.Unmarshal(normalized, &canonical) != nil {
		return ErrInvalid
	}
	for k, v := range input {
		if _, ok := canonical[k]; !ok || string(v) == "null" && string(canonical[k]) != "null" {
			return ErrInvalid
		}
	}
	return nil
}

func Load(path string) (Profile, error) {
	var p Profile
	raw, err := Read(path)
	if err != nil || Decode(raw, &p) != nil || p.Version != 2 || p.Tenant == "" || !strings.HasPrefix(p.Issuer, "https://") || !ValidHash(p.PublicSHA256) || !ValidHash(p.MinimumKeyset) || p.MinimumEpoch < 1 || p.AdmissionWaitMS < 0 || p.AdmissionWaitMS > 3000 || p.EndpointPolicy > 1 || p.Generation < 0 || !p.validMCPPin() {
		return Profile{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, s := range []string{p.OrganizationID, p.DeploymentID, p.CLIStream, p.DashboardStream} {
		if seen[s] || !ID(s) {
			return Profile{}, ErrInvalid
		}
		seen[s] = true
	}
	if (p.PlacementFile == "") != (p.PlacementWitness == "") || p.PlacementFile != "" && (!filepath.IsAbs(p.PlacementWitness) || p.PlacementFile == p.PlacementWitness) {
		return Profile{}, ErrInvalid
	}
	if p.ResourceFile != "" && p.ResourceFile == p.CredentialFile {
		return Profile{}, ErrInvalid
	}
	for _, v := range [][2]string{{p.ResourceFile, p.ResourceSHA256}, {p.CredentialFile, p.CredentialSHA256}, {p.PlacementFile, p.PlacementSHA256}} {
		if v[0] == "" && v[1] == "" {
			continue
		}
		data, err := Read(v[0])
		if err != nil || !ValidHash(v[1]) || SHA(data) != v[1] || path == v[0] {
			return Profile{}, ErrInvalid
		}
	}
	p.Digest = SHA(raw)
	return p, nil
}
func (p Profile) Match(profile nbjwt.Profile) error {
	raw, err := json.Marshal(profile)
	if err != nil || profile.Issuer != p.Issuer || profile.Tenant != p.Tenant || SHA(raw) != p.PublicSHA256 {
		return ErrInvalid
	}
	return nil
}

type witness struct {
	Digest   string `json:"allocationSHA256"`
	Observed int64  `json:"observedMS"`
	Expires  int64  `json:"expiresMS"`
	Healthy  bool   `json:"healthy"`
}

// Placed checks an optional, short-lived local observation. Stable deployment
// bytes bind the allocation. Loss of the observer closes admissions and maps.
func (p Profile) Placed() bool {
	if p.PlacementFile == "" {
		return p.PlacementWitness == "" && p.PlacementSHA256 == ""
	}
	_, _, ok := p.PlacementObservation()
	return ok
}

// PlacementObservation returns only the validity interval of a verified,
// currently healthy local witness, in UTC Unix milliseconds.
func (p Profile) PlacementObservation() (int64, int64, bool) {
	if p.PlacementFile == "" || p.PlacementWitness == "" || !ValidHash(p.PlacementSHA256) {
		return 0, 0, false
	}
	raw, e := Read(p.PlacementWitness)
	var w witness
	if e != nil || Decode(raw, &w) != nil || !w.Healthy || w.Digest != p.PlacementSHA256 {
		return 0, 0, false
	}
	now := time.Now().UnixMilli()
	if w.Observed > now || w.Observed <= now-5000 || w.Expires <= now || w.Expires > w.Observed+5000 {
		return 0, 0, false
	}
	return w.Observed, w.Expires, true
}
