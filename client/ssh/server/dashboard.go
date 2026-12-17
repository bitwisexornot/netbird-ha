// dashboard.go|client/ssh/server/dashboard.go|rev 4.2.0
package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"time"

	"github.com/gliderlabs/ssh"
	log "github.com/sirupsen/logrus"
	cryptossh "golang.org/x/crypto/ssh"

	"github.com/bitwisexornot/netbranch/client/internal/portal"
	"github.com/bitwisexornot/netbranch/shared/auth/jwt"
)

var errSSHEligibility = errors.New("SSH server requires valid JWT configuration")

func (c *JWTConfig) clone() *JWTConfig {
	if c == nil {
		return nil
	}
	copyConfig := *c
	copyConfig.Audiences = slices.Clone(c.Audiences)
	if copyConfig.MaxTokenAge == 0 {
		copyConfig.MaxTokenAge = DefaultJWTMaxTokenAge
	}
	return &copyConfig
}

func (s *Server) validListener(addr netip.AddrPort) bool {
	w := s.wgAddress
	return runtime.GOOS == "linux" && s.netstackNet == nil && addr.Port() == InternalSSHPort && w.IP.Is4() && w.Network.Contains(w.IP) &&
		(addr.Addr() == w.IP || w.IPv6.Is6() && w.IPv6Net.Contains(w.IPv6) && addr.Addr() == w.IPv6)
}

func (s *Server) loadSSH(ctx context.Context) (*portal.Site, *jwt.Verifier, time.Duration, error) {
	c := s.jwtConfig
	if c == nil || c.MaxTokenAge != DefaultJWTMaxTokenAge || !slices.Equal(c.Audiences, []string{jwt.DashboardAudience}) {
		return nil, nil, 0, errSSHEligibility
	}
	site, err := portal.Load(ctx, c.ManagementOrigin)
	if err != nil {
		return nil, nil, 0, errSSHEligibility
	}
	v, d, err := site.SSHKeys(ctx, c.Issuer, c.KeysLocation)
	if err != nil {
		return nil, nil, 0, errSSHEligibility
	}
	return site, v, d, nil
}

func (s *Server) refreshSSH(ctx context.Context, site *portal.Site, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			v, _, err := site.SSHKeys(ctx, s.jwtConfig.Issuer, s.jwtConfig.KeysLocation)
			s.mu.Lock()
			if ctx.Err() != nil {
				s.mu.Unlock()
				return
			}
			s.verifier = v
			s.mu.Unlock()
			if err != nil {
				log.Warn("SSH admission suspended until issuer trust is current")
			}
		}
	}
}

// Caller holds s.mu. Wake eligible new logins on a fresh map.
func (s *Server) signalAuthChange() {
	if s.authChanged != nil {
		close(s.authChanged)
	}
	s.authChanged = make(chan struct{})
}

// dashboardGeneration binds a verified token to its SSH map entry. The wire
// format prefixes each field with its eight-byte big-endian byte count.
func dashboardGeneration(issuer, jti string) [32]byte {
	const domain, kind = "netbranch", "token"
	frame := make([]byte, 0, 5*8+len(domain)+len(kind)+len(issuer)+len(jwt.DashboardAudience)+len(jti))
	for _, field := range [...]string{domain, kind, issuer, jwt.DashboardAudience, jti} {
		frame = binary.BigEndian.AppendUint64(frame, uint64(len(field)))
		frame = append(frame, field...)
	}
	return sha256.Sum256(frame)
}

func (s *Server) passwordHandler(ctx ssh.Context, password string) bool {
	if ctx == nil || password == "" {
		return false
	}
	login := ctx.User()
	pre, ok := ctx.Value(preAuthConnKey{}).(cryptossh.ConnMetadata)
	if !ok || login == "" || login != pre.User() {
		return false
	}
	conn, ok := ctx.Value(netConnContextKey{}).(*trackedConn)
	if !ok || conn.server != s {
		return false
	}
	// Only an otherwise valid signed generation may wait for propagation.
	// Neither a bad signature nor an unknown kid can trigger any fetch.
	attempt, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for {
		s.mu.RLock()
		v := s.verifier
		s.mu.RUnlock()
		if v == nil {
			return false
		}
		claims, err := v.VerifySSH(attempt, password)
		if err != nil {
			return false
		}
		generation := dashboardGeneration(claims.Issuer, claims.TokenID)
		s.mu.Lock()
		_, tracked := s.openConns[conn]
		if !tracked || s.sshServer == nil || s.verifier != v || ctx.Value(ssh.ContextKeyServer) != s.sshServer || attempt.Err() != nil {
			s.mu.Unlock()
			return false
		}
		if !s.authorizer.AuthorizeSSH(claims.Subject, login, generation) {
			changed := s.authChanged
			s.mu.Unlock()
			select {
			case <-attempt.Done():
				return false
			case <-changed:
				continue
			}
		}
		s.mu.Unlock()
		// Resolve only the OS user allowed by the map. A fallback to the
		// running service principal would escape the rule.
		local, err := s.userNameLookup(login)
		if err != nil || local == nil || local.Username != login {
			return false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.openConns[conn]; !ok || s.sshServer == nil || s.verifier != v || attempt.Err() != nil ||
			!claims.ExpiresAt.After(time.Now()) || time.Since(claims.IssuedAt) > 10*time.Minute ||
			!s.authorizer.AuthorizeSSH(claims.Subject, login, generation) {
			return false
		}
		// Under the same lock as UpdateSSHAuth, including registration of
		// the connection before any shell or forwarding channel can open.
		key := connKey(conn.remoteAddr)
		if _, exists := s.connections[key]; exists {
			return false
		}
		s.pendingAuthJWT[newAuthKey(login, ctx.RemoteAddr())] = claims.Subject
		s.connections[key] = &connState{username: login, remoteAddr: ctx.RemoteAddr(), jwtUsername: claims.Subject,
			generation: generation, conn: conn, expiry: time.AfterFunc(time.Until(claims.ExpiresAt), func() { _ = conn.Close() })}
		return true
	}
}
