// site.go | client/internal/portal/site.go | rev 4.0.0
// Package portal implements foreground-only native user enrollment.
package portal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/bitwisexornot/netbranch/shared/auth"
	"github.com/bitwisexornot/netbranch/shared/auth/jwt"
	mgm "github.com/bitwisexornot/netbranch/shared/management/client"
)

var ErrSite = errors.New("a protected native portal profile matching this management origin and account is required")

type profile struct {
	ManagementOrigin string      `json:"managementOrigin"`
	Subject          string      `json:"subject"`
	Identity         jwt.Profile `json:"identity"`
}

// Site is never created from Management-provided discovery data.
type Site struct {
	config     profile
	verifier   *jwt.Verifier
	journalDir string
	trust      [32]byte
}

type mobileRoot struct{}

// WithMobileRoot selects the sandboxed no-backup directory for this app instance.
// Desktop clients ignore a mobile root.
func WithMobileRoot(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, mobileRoot{}, dir)
}

func Load(ctx context.Context, management string) (*Site, error) {
	file, cache, err := paths(ctx)
	if err != nil || !protected(file) {
		return nil, ErrSite
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, ErrSite
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(b) > 16384 {
		return nil, ErrSite
	}
	fields, err := decodeObject(b)
	if err != nil || len(fields) != 3 || fields["identity"] == nil || fields["subject"] == nil || fields["managementOrigin"] == nil {
		return nil, ErrSite
	}
	var p profile
	if jwt.DecodeConfigJSON(bytes.NewReader(b), &p) != nil || p.Identity.Validate() != nil ||
		!jwt.ValidPairedIssuer(p.Identity.Issuer) || p.Identity.CAFile == file ||
		filepath.Dir(file) != filepath.Dir(p.Identity.CAFile) || !protected(p.Identity.CAFile) {
		return nil, ErrSite
	}
	subject, err := uuid.Parse(p.Subject)
	if err != nil || subject == uuid.Nil || subject.String() != p.Subject {
		return nil, ErrSite
	}
	u, err := url.Parse(p.ManagementOrigin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || p.ManagementOrigin != "https://"+u.Host || !matchesOrigin(p.ManagementOrigin, management) {
		return nil, ErrSite
	}
	if err = os.MkdirAll(cache, 0700); err != nil || !privateDirectory(cache) {
		return nil, ErrSite
	}
	ca, err := os.Open(p.Identity.CAFile)
	if err != nil {
		return nil, ErrSite
	}
	defer ca.Close()
	data, err := io.ReadAll(io.LimitReader(ca, (1<<20)+1))
	if err != nil || len(data) == 0 || len(data) > 1<<20 {
		return nil, ErrSite
	}
	name := fmt.Sprintf("%x.epoch", sha256.Sum256([]byte(p.Identity.Issuer)))
	v, err := jwt.NewVerifier(p.Identity, jwt.NewFileEpochStore(filepath.Join(cache, name)))
	if err != nil {
		return nil, ErrSite
	}
	return &Site{config: p, verifier: v, journalDir: cache, trust: sha256.Sum256(data)}, nil
}

// Recheck enrollment after a prompt and again before a handoff. An
// operator replacing either trust file must force fresh user approval.
func (s *Site) current(ctx context.Context) bool {
	current, err := Load(ctx, s.config.ManagementOrigin)
	return err == nil && current.config == s.config && current.trust == s.trust && current.journalDir == s.journalDir
}

// Only the HTTPS default port and the root slash have equivalent spellings.
func matchesOrigin(trusted, requested string) bool {
	normalize := func(s string) string { return strings.TrimSuffix(strings.TrimSuffix(s, "/"), ":443") }
	return normalize(trusted) == normalize(requested)
}

func (s *Site) Origin() string  { return s.config.Identity.ClientOrigin }
func (s *Site) Subject() string { return s.config.Subject }

func (s *Site) Verify(ctx context.Context, raw string) (auth.UserAuth, error) {
	claims, _, err := s.verifier.Verify(ctx, raw, jwt.CLIAudience)
	if err != nil || claims.Subject != s.Subject() || claims.Issuer != s.config.Identity.Issuer || claims.Audience != jwt.CLIAudience {
		return auth.UserAuth{}, ErrIdentity
	}
	return claims, nil
}

// VerifyPeer prevents a compromised foreground process from submitting a
// valid but different device's CLI generation to this daemon.
func (s *Site) VerifyPeer(ctx context.Context, raw, private string) (auth.UserAuth, error) {
	expected, err := PeerDigest(private)
	if err != nil {
		return auth.UserAuth{}, ErrIdentity
	}
	got, err := s.Verify(ctx, raw)
	if err != nil || got.PeerSHA256 != expected {
		return auth.UserAuth{}, ErrIdentity
	}
	return got, nil
}

// OperationContext transfers only public binding metadata to the local
// Management transport. A zero deadline permits read-only recovery.
func (s *Site) OperationContext(ctx context.Context, deadline time.Time) context.Context {
	return mgm.WithMutationJournal(ctx, s.journalDir, s.config.ManagementOrigin, s.config.Identity.Issuer, s.Subject(), deadline)
}
