// dashboard_test.go|client/ssh/server/dashboard_test.go|rev 4.1.0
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
	"sync"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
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
	now := time.Now()
	token := gojwt.NewWithClaims(gojwt.SigningMethodES256, gojwt.MapClaims{"iss": fixtureIssuer, "sub": fixtureSubject, "aud": jwt.DashboardAudience, "iat": now.Unix(), "exp": now.Unix() + 900, "jti": fixtureJTI, "preferred_username": "admin", "groups": []string{}})
	token.Header["kid"] = "test"
	raw, err := token.SignedString(key)
	require.NoError(t, err)
	id, err := sshauth.HashUserID(fixtureSubject)
	require.NoError(t, err)
	cfg := &sessionauth.Config{UserIDClaim: "sub", AuthorizedUsers: []sshauth.UserIDHash{id}, MachineUsers: map[string][]uint32{"*": {0}},
		Generations: map[[32]byte]sshauth.UserIDHash{dashboardGeneration(fixtureIssuer, fixtureJTI): id}}
	signer, err := cryptossh.ParsePrivateKey(hostPEM)
	require.NoError(t, err)
	return &dashboardFixture{verifier, raw, signer.PublicKey(), cfg}
}

func fixtureFor(addr string) *dashboardFixture {
	f, _ := fixtures.Load(addr)
	return f.(*dashboardFixture)
}

func StartTestServer(t *testing.T, s *Server) string {
	t.Helper()
	f := fixtureKeys(t, s.hostKeyPEM)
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

func dialFixture(ctx context.Context, addr, login string) (*sshclient.Client, error) {
	f := fixtureFor(addr)
	c, err := cryptossh.Dial("tcp", addr, &cryptossh.ClientConfig{User: login, Auth: []cryptossh.AuthMethod{cryptossh.Password(f.raw)}, HostKeyCallback: cryptossh.FixedHostKey(f.key), Timeout: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	return sshclient.New(c), nil
}

func TestDashboardSSHRevocation(t *testing.T) {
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
