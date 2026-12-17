// host.go|management/internals/shared/grpc/host.go|rev 4.1.0
package grpc

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"github.com/bitwisexornot/netbranch/management/server/authority"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/sshauth"
	"slices"
	"strings"
)

func buildJWTConfig(profile nbjwt.Profile) *rpc.JWTConfig {
	if profile.Validate() != nil || profile.JWKSURL != profile.Issuer+"/.well-known/jwks.json" || !nbjwt.ValidPairedIssuer(profile.Issuer) {
		return nil
	}
	return &rpc.JWTConfig{Issuer: profile.Issuer, KeysLocation: profile.JWKSURL, Audiences: []string{nbjwt.DashboardAudience}, MaxTokenAge: 600}
}

// Derive a stable index for each subject. A temporary AuthorizedUser is never
// an implicit wildcard over a host-admin policy's local account restrictions.
func hostUser(users *[][]byte, local map[string]*rpc.MachineUserIndexes, hash []byte, names []string) uint32 {
	i := slices.IndexFunc(*users, func(other []byte) bool { return slices.Equal(hash, other) })
	if i < 0 {
		i = len(*users)
		*users = append(*users, hash)
	}
	if len(names) == 0 {
		names = []string{"*"}
	}
	for _, name := range names {
		if name == "" {
			continue
		}
		if local[name] == nil {
			local[name] = &rpc.MachineUserIndexes{}
		}
		v := local[name]
		if !slices.Contains(v.Indexes, uint32(i)) {
			v.Indexes = append(v.Indexes, uint32(i))
		}
	}
	return uint32(i)
}

func projectHostRules(profile nbjwt.Profile, rules []authority.HostRule, nm *rpc.NetworkMap) (*rpc.SSHConfig, error) {
	cfg := &rpc.SSHConfig{}
	ssh := &rpc.SSHAuth{UserIDClaim: "sub", MachineUsers: map[string]*rpc.MachineUserIndexes{}}
	vnc := &rpc.VNCAuth{MachineUsers: map[string]*rpc.MachineUserIndexes{}}
	generations := map[string]bool{}
	sessions := map[string]bool{}
	for _, r := range rules {
		shell := r.Protocol == "netbranch-ssh"
		if shell {
			cfg.SshEnabled = true
		}
		if r.Subject == "" {
			continue
		}
		hash, err := sshauth.HashUserID(r.Subject)
		if err != nil {
			return nil, deniedPeer()
		}
		if shell {
			index := hostUser(&ssh.AuthorizedUsers, ssh.MachineUsers, hash[:], r.Users)
			if !generations[r.Generation] {
				generation, e := hex.DecodeString(r.Generation)
				if e != nil || len(generation) != 32 {
					return nil, deniedPeer()
				}
				ssh.GenerationSha256 = append(ssh.GenerationSha256, generation)
				ssh.GenerationUserIndexes = append(ssh.GenerationUserIndexes, index)
				generations[r.Generation] = true
			}
		} else if r.Protocol == "netbranch-vnc" && r.SessionKey != "" {
			hostUser(&vnc.AuthorizedUsers, vnc.MachineUsers, hash[:], r.Users)
			if sessions[r.SessionKey] {
				continue
			}
			key, e := base64.StdEncoding.Strict().DecodeString(r.SessionKey)
			if e != nil || len(key) != 32 {
				return nil, deniedPeer()
			}
			vnc.SessionPubKeys = append(vnc.SessionPubKeys, &rpc.SessionPubKey{PubKey: key, UserIdHash: hash[:], DisplayName: r.Subject})
			sessions[r.SessionKey] = true
		}
	}
	if cfg.SshEnabled {
		cfg.JwtConfig = buildJWTConfig(profile)
		if cfg.JwtConfig == nil {
			return nil, deniedPeer()
		}
	}
	if nm != nil {
		nm.SshAuth, nm.VncAuth = ssh, vnc
		if nm.PeerConfig != nil {
			nm.PeerConfig.SshConfig = cfg
		}
	}
	return cfg, nil
}

func (p *endpointSession) hostMap(ctx context.Context, key string, m *rpc.SyncResponse, serial uint64) error {
	if err := materializeEndpoint(ctx, key, m, serial); err != nil {
		return err
	}
	if p.identity == nil {
		return nil
	}
	rules, err := p.store.HostRules(ctx, key)
	if err != nil {
		return peerAuthorityError(err)
	}
	cfg, err := projectHostRules(*p.identity, rules, m.NetworkMap)
	if err != nil {
		return err
	}
	if m.PeerConfig != nil {
		m.PeerConfig.SshConfig = cfg
	}
	return nil
}

// The in-browser client is deliberately same-origin. It never receives
// ordinary native peer relay addresses or an unreviewed Signal host.
func browserOrigin(p nbjwt.Profile, c *rpc.NetbranchConfig) error {
	if c == nil {
		return nil
	}
	if p.Validate() != nil {
		return deniedPeer()
	}
	host := strings.TrimPrefix(p.DashboardOrigin, "https://")
	if c.Signal != nil {
		c.Signal = &rpc.HostConfig{Uri: host, Protocol: rpc.HostConfig_HTTPS}
	}
	if c.Relay != nil {
		c.Relay.Urls = []string{"rels://" + host}
	}
	return nil
}
