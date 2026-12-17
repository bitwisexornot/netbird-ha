// ssh.go|client/internal/portal/ssh.go|rev 4.2.0
package portal

import (
	"context"
	"errors"
	"runtime"
	"time"

	"github.com/bitwisexornot/netbranch/shared/auth"
	"github.com/bitwisexornot/netbranch/shared/auth/jwt"
)

// SSHKeys binds remote shell admission to the locally enrolled issuer. The
// remote user is selected by the map, never by the local workstation subject.
func (s *Site) SSHKeys(ctx context.Context, issuer, location string) (*jwt.Verifier, time.Duration, error) {
	p := s.config.Identity
	if p.Issuer != issuer || p.JWKSURL != location || !s.current(ctx) || s.verifier.Refresh(ctx) != nil {
		return nil, 0, ErrSite
	}
	return s.verifier, time.Duration(p.RefreshSeconds) * time.Second, nil
}

// VerifyDashboard is only for the administrator's own foreground sign-in.
func (s *Site) VerifyDashboard(ctx context.Context, raw string) (auth.UserAuth, error) {
	claims, _, err := s.verifier.Verify(ctx, raw, jwt.DashboardAudience)
	if err != nil || claims.Subject != s.Subject() || claims.MCPStopSHA256 != "" || claims.PeerSHA256 != "" || time.Since(claims.IssuedAt) > 10*time.Minute {
		return auth.UserAuth{}, ErrIdentity
	}
	return claims, nil
}

// InteractiveSSH never makes a peer or replaces a CLI generation. The
// password and current factor are consumed in the foreground process only.
// On success the caller owns this single Dashboard session until it logs out.
func InteractiveSSH(ctx context.Context, management, operation string, prompt Prompt, submit func(context.Context, string) error) (*Session, error) {
	if runtime.GOOS != "linux" || !validDashboardOperation(operation) {
		return nil, ErrDenied
	}
	var approved *Session
	err := foreground(ctx, management, prompt, true, func(ctx context.Context, site *Site, c Credentials, probe func() bool) error {
		p := site.config.Identity
		client, err := jwt.NewPortalTLSClient(p.DashboardOrigin, p.CAFile)
		if err != nil {
			return ErrSite
		}
		session := &Session{site: site, client: client, dashboard: true, operation: operation}
		if err = session.Login(ctx, c); err != nil {
			session.Close()
			return err
		}
		raw, err := session.Capability()
		if err == nil {
			if !probe() || !site.current(ctx) || ctx.Err() != nil {
				err = ErrStale
			} else {
				err = submit(ctx, raw)
			}
		}
		if err != nil {
			if session.Logout(context.WithoutCancel(ctx)) != nil {
				return errors.Join(err, ErrUnknown)
			}
		} else {
			approved = session
		}
		return err
	})
	return approved, err
}

// DashboardID exposes only the verified public operation identifier to the
// attending user. The caller can reconcile this session if logout is lost.
func (s *Session) DashboardID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dashboard {
		return ""
	}
	return s.current.tokenID
}
