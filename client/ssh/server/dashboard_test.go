// dashboard_test.go|client/ssh/server/dashboard_test.go|rev 4.2.0
package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	cryptossh "golang.org/x/crypto/ssh"

	"github.com/bitwisexornot/netbranch/client/iface/wgaddr"
	nbssh "github.com/bitwisexornot/netbranch/client/ssh"
	sshclient "github.com/bitwisexornot/netbranch/client/ssh/client"
	"github.com/bitwisexornot/netbranch/shared/auth/jwt"
	"github.com/bitwisexornot/netbranch/shared/sessionauth"
	"github.com/bitwisexornot/netbranch/shared/sshauth"
)

const fixtureIssuer = "https://issuer.example"
const fixtureSubject = "c78d8574-1f88-422f-b315-ed1cd8a4daea"
const fixtureJTI = "2fdea035-264f-4d90-bc8d-410dc74c3d58"

var fixtures sync.Map

type dashboardFixture struct {
	verifier *jwt.Verifier
	raw      string
	key      cryptossh.PublicKey
	auth     *sessionauth.Config
	profile  jwt.Profile
	signKey  *ecdsa.PrivateKey
}

func signDashboardFixture(t *testing.T, key *ecdsa.PrivateKey, subject, jti string) string {
	t.Helper()
	now := time.Now()
	token := gojwt.NewWithClaims(gojwt.SigningMethodES256, gojwt.MapClaims{"iss": fixtureIssuer, "sub": subject, "aud": jwt.DashboardAudience, "iat": now.Unix(), "exp": now.Unix() + 900, "jti": jti, "preferred_username": "admin", "groups": []string{}})
	token.Header["kid"] = "test"
	raw, err := token.SignedString(key)
	require.NoError(t, err)
	return raw
}

// The detached protocol fixture serves a dedicated local TCP socket and an
// ephemeral TLS 1.3 publisher. The production path still loads protected files.
func fixtureKeys(t *testing.T, hostPEM []byte) *dashboardFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	point, err := key.PublicKey.Bytes()
	require.NoError(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	body := []byte(fmt.Sprintf("{\"keys\":[{\"alg\":\"ES256\",\"kty\":\"EC\",\"use\":\"sig\",\"crv\":\"P-256\",\"kid\":\"test\",\"x\":\"%s\",\"y\":\"%s\"}]}\n", enc(point[1:33]), enc(point[33:])))
	keys := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		for k, v := range map[string]string{"Version": "1", "Issuer": fixtureIssuer, "Purpose": "sig", "Epoch": "1", "SHA256": fmt.Sprintf("%x", sha256.Sum256(body))} {
			w.Header().Set("X-WAVE-JWKS-"+k, v)
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(keys.Close)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	ca := filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: keys.Certificate().Raw}), 0600))
	profile := jwt.Profile{Version: 1, Issuer: fixtureIssuer, JWKSURL: keys.URL + "/.well-known/jwks.json", CAFile: ca, DashboardOrigin: keys.URL, ClientOrigin: "https://cli.example", Tenant: "test", RefreshSeconds: 60, MaxStaleSeconds: 300, PeerLeaseSeconds: 900}
	verifier, err := jwt.NewVerifier(profile, jwt.NewFileEpochStore(filepath.Join(dir, "keys.epoch")))
	require.NoError(t, err)
	require.NoError(t, verifier.Refresh(t.Context()))
	raw := signDashboardFixture(t, key, fixtureSubject, fixtureJTI)
	id, err := sshauth.HashUserID(fixtureSubject)
	require.NoError(t, err)
	cfg := &sessionauth.Config{UserIDClaim: "sub", AuthorizedUsers: []sshauth.UserIDHash{id}, MachineUsers: map[string][]uint32{"*": {0}},
		Generations: map[[32]byte]sshauth.UserIDHash{dashboardGeneration(fixtureIssuer, fixtureJTI): id}}
	signer, err := cryptossh.ParsePrivateKey(hostPEM)
	require.NoError(t, err)
	return &dashboardFixture{verifier, raw, signer.PublicKey(), cfg, profile, key}
}

func fixtureFor(addr string) *dashboardFixture {
	f, _ := fixtures.Load(addr)
	return f.(*dashboardFixture)
}

func StartTestServer(t *testing.T, s *Server) string {
	t.Helper()
	return startDashboardFixture(t, s, fixtureKeys(t, s.hostKeyPEM))
}

func startDashboardFixture(t *testing.T, s *Server, f *dashboardFixture) string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wgAddress = wgaddr.Address{IP: netip.MustParseAddr("127.0.0.2"), Network: netip.MustParsePrefix("127.0.0.0/8")}
	s.suSupportsPty = s.detectSuPtySupport(t.Context())
	s.loginIsUtilLinux = s.detectUtilLinuxLogin(t.Context())
	s.verifier = f.verifier
	s.authorizer.Update(f.auth)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv, err := s.createSSHServer(ln.Addr())
	require.NoError(t, err)
	s.listener = ln
	s.sshServer = srv
	addr := ln.Addr().String()
	fixtures.Store(addr, f)
	t.Cleanup(func() { fixtures.Delete(addr); _ = s.Stop() })
	go func() { _ = srv.Serve(ln) }()
	return addr
}

// Two listeners in one test process use distinct host keys, separate enrollment
// caches and the same publisher and map grant. A second
// valid Dashboard generation for the same subject must survive retiring the
// first generation, including actual OS-user execution on both listeners.
func TestDashboardTwoDestinationScopedRetirement(t *testing.T) {
	operator, err := user.Lookup("operator")
	if err != nil || operator.Uid == "0" {
		t.Skip("requires a disposable Debian guest with a nonroot operator account")
	}
	firstKey, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)
	secondKey, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)
	first := New(&Config{HostKeyPEM: firstKey})
	second := New(&Config{HostKeyPEM: secondKey})
	f := fixtureKeys(t, firstKey)
	g := *f
	host, err := cryptossh.ParsePrivateKey(secondKey)
	require.NoError(t, err)
	g.key = host.PublicKey()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	g.verifier, err = jwt.NewVerifier(f.profile, jwt.NewFileEpochStore(filepath.Join(dir, "keys.epoch")))
	require.NoError(t, err)
	require.NoError(t, g.verifier.Refresh(t.Context()))
	liveGeneration := uuid.NewString()
	live := signDashboardFixture(t, f.signKey, fixtureSubject, liveGeneration)
	f.auth.MachineUsers = map[string][]uint32{operator.Username: {0}}
	f.auth.Generations[dashboardGeneration(fixtureIssuer, liveGeneration)] = f.auth.AuthorizedUsers[0]
	addr1 := startDashboardFixture(t, first, f)
	addr2 := startDashboardFixture(t, second, &g)
	dial := func(addr, raw string, key cryptossh.PublicKey) (*cryptossh.Client, error) {
		return cryptossh.Dial("tcp", addr, &cryptossh.ClientConfig{
			User: operator.Username, HostKeyCallback: cryptossh.FixedHostKey(key),
			Auth: []cryptossh.AuthMethod{cryptossh.Password(raw)}, Timeout: 12 * time.Second,
		})
	}
	c, err := dial(addr2, f.raw, f.key)
	require.Error(t, err, "an unrelated host key was accepted")
	require.Nil(t, c)
	retiring := make([]*cryptossh.Client, 0, 2)
	unaffected := make([]*cryptossh.Client, 0, 2)
	accountCommand := func(c *cryptossh.Client) {
		t.Helper()
		sess, err := c.NewSession()
		require.NoError(t, err)
		defer sess.Close()
		out, err := sess.CombinedOutput("id -un")
		require.NoError(t, err)
		require.Equal(t, operator.Username, strings.TrimSpace(string(out)))
	}
	for _, addr := range []string{addr1, addr2} {
		key := fixtureFor(addr).key
		c, err := dial(addr, f.raw, key)
		require.NoError(t, err)
		defer c.Close()
		accountCommand(c)
		retiring = append(retiring, c)
		c, err = dial(addr, live, key)
		require.NoError(t, err)
		defer c.Close()
		accountCommand(c)
		unaffected = append(unaffected, c)
	}
	for _, s := range []*Server{first, second} {
		cfg := s.AuthConfig()
		delete(cfg.Generations, dashboardGeneration(fixtureIssuer, fixtureJTI))
		s.UpdateSSHAuth(cfg)
	}
	for _, c := range retiring {
		ended := make(chan error, 1)
		go func() { ended <- c.Wait() }()
		select {
		case err := <-ended:
			require.Error(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("retired session remained authenticated")
		}
	}
	for _, c := range unaffected {
		accountCommand(c)
	}
	foreign := signDashboardFixture(t, f.signKey, uuid.NewString(), uuid.NewString())
	c, err = dial(addr2, foreign, g.key)
	require.Error(t, err)
	require.Nil(t, c)
}

func dialFixture(ctx context.Context, addr, login string) (*sshclient.Client, error) {
	f := fixtureFor(addr)
	c, err := cryptossh.Dial("tcp", addr, &cryptossh.ClientConfig{User: login, Auth: []cryptossh.AuthMethod{cryptossh.Password(f.raw)}, HostKeyCallback: cryptossh.FixedHostKey(f.key), Timeout: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	return sshclient.New(c), nil
}

func TestDashboardSSHRevocation(t *testing.T) {
	// Independent SHA-256 vectors over u64be(length) and the UTF-8 bytes of
	// each field. Synthetic inputs exercise framing only, never token admission.
	for _, v := range []struct{ name, issuer, jti, want string }{
		{"published", fixtureIssuer, "00000000-0000-4000-8000-00000000000a", "869c15f4f48c7949a1d19c5cae2ad6da11f80fd1444b8b3a68a411427b2ef0ed"},
		{"login fixture", fixtureIssuer, fixtureJTI, "e1fb2d935a609d969364c02fbced2de75a2562933a6afb061d3e6eab5740206b"},
		{"two-byte length", fixtureIssuer, strings.Repeat("a", 256), "798d52ae7f76d900100112b013d19531db0302520792125028b779eab03ace26"},
		{"UTF-8", "https://issuer.example/节点", "café-Δ", "7032c8e3d87328bbf4dc48452e9dcb8e44ff5966196188424ed2272dd9246052"},
		// These tuples have identical concatenated bytes without length prefixes.
		{"left boundary", "a", "netbranch-dashboardb", "0c2b1ee5421beeb85820e96f3672f3d86cb2389a6ecfbe9abebbaaee9f44d851"},
		{"right boundary", "anetbranch-dashboard", "b", "639c85ee76eb88cf1729819db8b9f1293b7f6fafdf80e0338d27917374bd467b"},
	} {
		require.Equal(t, v.want, fmt.Sprintf("%x", dashboardGeneration(v.issuer, v.jti)), v.name)
	}

	key, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)
	s := New(&Config{HostKeyPEM: key})
	s.SetAllowRootLogin(true)
	addr := StartTestServer(t, s)
	f := fixtureFor(addr)
	user, err := user.Current()
	require.NoError(t, err)
	conf := &cryptossh.ClientConfig{User: user.Username, HostKeyCallback: cryptossh.FixedHostKey(f.key), Timeout: 10 * time.Second}
	signer, err := cryptossh.ParsePrivateKey(key)
	require.NoError(t, err)
	for _, m := range []cryptossh.AuthMethod{nil, cryptossh.Password("unrelated"), cryptossh.PublicKeys(signer)} {
		conf.Auth = nil
		if m != nil {
			conf.Auth = []cryptossh.AuthMethod{m}
		}
		c, e := cryptossh.Dial("tcp", addr, conf)
		require.Error(t, e)
		require.Nil(t, c)
	}
	conf.Auth = []cryptossh.AuthMethod{cryptossh.Password(f.raw)}
	c, err := cryptossh.Dial("tcp", addr, conf)
	require.NoError(t, err)
	defer c.Close()
	sess, err := c.NewSession()
	require.NoError(t, err)
	defer sess.Close()
	current := s.AuthConfig()
	require.Equal(t, f.auth.Generations, current.Generations)
	current.Generations = nil
	s.UpdateSSHAuth(current)
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err = <-done:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("retired Dashboard generation kept its SSH connection")
	}
}
