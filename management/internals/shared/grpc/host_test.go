// host_test.go|management/internals/shared/grpc/host_test.go|rev 4.1.0
package grpc

import (
	"encoding/base64"
	"github.com/bitwisexornot/netbranch/management/server/authority"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"strings"
	"testing"
)

func TestHostGenerationProjection(t *testing.T) {
	p := nbjwt.Profile{Version: 1, Issuer: "https://issuer.example", JWKSURL: "https://issuer.example/.well-known/jwks.json", CAFile: "/etc/netbranch/issuer-ca.pem", Tenant: "tenant", DashboardOrigin: "https://issuer.example", ClientOrigin: "https://cli.example", RefreshSeconds: 10, MaxStaleSeconds: 20, PeerLeaseSeconds: 60}
	u := "6fa6b071-df83-4eb7-815f-9d279e32ee4d"
	ssh := authority.HostRule{Subject: u, Protocol: "netbranch-ssh", Generation: strings.Repeat("a", 64), Users: []string{"operator"}}
	second := ssh
	second.Generation = strings.Repeat("b", 64)
	vnc := ssh
	vnc.Protocol = "netbranch-vnc"
	vnc.SessionKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	nm := &rpc.NetworkMap{}
	cfg, e := projectHostRules(p, []authority.HostRule{ssh, ssh, second, vnc}, nm)
	if e != nil || !cfg.SshEnabled || cfg.JwtConfig.MaxTokenAge != 600 || len(cfg.JwtConfig.Audiences) != 1 || cfg.JwtConfig.Audiences[0] != "netbranch-dashboard" {
		t.Fatal("issuer profile")
	}
	jwt := cfg.JwtConfig.ProtoReflect()
	legacy := jwt.Descriptor().Fields().ByName("audience")
	if legacy == nil || jwt.Get(legacy).String() != "" {
		t.Fatal("expected an empty legacy audience")
	}
	a := nm.SshAuth
	if len(a.AuthorizedUsers) != 1 || len(a.GenerationSha256) != 2 || len(a.GenerationUserIndexes) != 2 || a.GenerationUserIndexes[1] != 0 || a.MachineUsers["*"] != nil || len(a.MachineUsers["operator"].Indexes) != 1 || len(nm.VncAuth.SessionPubKeys) != 1 {
		t.Fatal("invalid grant projection")
	}
	if _, e = projectHostRules(p, nil, nm); e != nil || len(nm.SshAuth.AuthorizedUsers)+len(nm.VncAuth.SessionPubKeys) != 0 {
		t.Fatal("stale grant after logout")
	}
	p.JWKSURL = "https://other.example/.well-known/jwks.json"
	if _, e = projectHostRules(p, []authority.HostRule{ssh}, nm); e == nil {
		t.Fatal("unrelated keyset allowed")
	}
}
