// mcp_test.go|management/internals/server/mcp_test.go|rev 4.1.0
//go:build linux

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/redis/go-redis/v9"

	"github.com/bitwisexornot/netbranch/management/internals/modules/mcpapi"
	nbconfig "github.com/bitwisexornot/netbranch/management/internals/server/config"
	"github.com/bitwisexornot/netbranch/management/internals/shared/db"
	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/http/handlers/routes"
	"github.com/bitwisexornot/netbranch/management/server/http/middleware"
	"github.com/bitwisexornot/netbranch/management/server/mock_server"
	"github.com/bitwisexornot/netbranch/route"
)

var mcpQualification = flag.String("mcp-qualification", "", "protected absolute QEMU fixture file")

//go:embed mcp_suspensions.sql
var mcpSuspensions string

const probeHost = "mcp.example"

type testRecord = map[string]any

func mcpBytes(t *testing.T, v any) []byte {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

func signedRecord(t *testing.T, key ed25519.PrivateKey, kind string, v testRecord) []byte {
	raw := mcpBytes(t, v)
	enc := base64.RawURLEncoding.EncodeToString
	return []byte(enc(raw) + "." + enc(ed25519.Sign(key, append([]byte("netbranch/mcp/"+kind+"\x00"), raw...))))
}

func mcpCertificate(t *testing.T, serial int64, ca *x509.Certificate, parent ed25519.PrivateKey) (*x509.Certificate, ed25519.PrivateKey, []byte, []byte) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	crt := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "fixture"}, DNSNames: []string{probeHost}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	if ca == nil {
		crt.IsCA = true
		crt.KeyUsage |= x509.KeyUsageCertSign
		ca = crt
		parent = key
	}
	raw, e := x509.CreateCertificate(rand.Reader, crt, ca, pub, parent)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return parsed, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
}

func TestMCPManagement(t *testing.T) {
	if *mcpQualification == "" {
		t.Skip("requires a separate disposable PostgreSQL database and private Redis socket in QEMU")
	}
	vm, e := exec.Command("/usr/bin/systemd-detect-virt", "--vm").Output()
	if e != nil || strings.TrimSpace(string(vm)) != "qemu" || os.Geteuid() != 0 {
		t.Fatal("run in isolated guest")
	}
	var fixture struct {
		DSN   string `json:"dsn"`
		Redis string `json:"redisSocket"`
	}
	raw, e := deployment.ReadSecret(*mcpQualification)
	if e != nil || deployment.Decode(raw, &fixture) != nil || !filepath.IsAbs(fixture.Redis) {
		t.Fatal("invalid fixture")
	}

	dir, e := os.MkdirTemp(filepath.Dir(*mcpQualification), "probe-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	put := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	ctx := t.Context()
	authority, e := db.OpenPostgres(ctx, fixture.DSN, db.DefaultPoolConfig)
	if e != nil {
		t.Fatal("PostgreSQL unavailable")
	}
	defer authority.Close()
	pool := authority.DB(nil).Statement.ConnPool
	var fresh bool
	if pool.QueryRowContext(ctx, `SELECT current_database()='mcp_probe' AND current_user='mcp_probe' AND NOT rolsuper AND to_regclass('public.users') IS NULL FROM pg_roles WHERE rolname=current_user`).Scan(&fresh) != nil || !fresh {
		t.Fatal("refusing non-fixture database")
	}
	run := func(query string, args ...any) {
		t.Helper()
		if _, e := pool.ExecContext(ctx, query, args...); e != nil {
			t.Fatal(e)
		}
	}
	run(mcpSuspensions)
	run(`CREATE TABLE authority_site(singleton bool,version integer,tenant text,issuer text);
 CREATE TABLE authority_deployment(id bool,active bool,config_digest text);
 CREATE TABLE authority_bindings(subject uuid,user_id text,account_id text,approved_role text,disabled bool,conflicted bool,reconciled bool,fenced_at bigint);
 CREATE TABLE accounts(id text,settings_jwt_groups_enabled bool);
 CREATE TABLE users(id text,account_id text,role text,blocked bool,pending_approval bool,is_service_user bool);
 INSERT INTO authority_site VALUES(true,2,'tenant','https://issuer.example');
 INSERT INTO accounts VALUES('account',true);
 INSERT INTO users VALUES('local','account','owner',false,false,false)`)
	subject := uuid.NewString()
	run("INSERT INTO authority_bindings VALUES($1,'local','account','owner',false,false,true,0)", subject)

	client := func() *redis.Client {
		r := redis.NewClient(&redis.Options{Network: "unix", Addr: fixture.Redis})
		t.Cleanup(func() { _ = r.Close() })
		return r
	}
	a, b := client(), client()
	scope := "test:" + uuid.NewString() + ":"
	if !mcpAdmit(ctx, a, scope, "x") {
		t.Fatal("rate limit unavailable")
	}
	if a.Set(ctx, scope+deployment.SHA([]byte("x")), 59, time.Minute).Err() != nil || !mcpAdmit(ctx, b, scope, "x") || mcpAdmit(ctx, a, scope, "x") {
		t.Fatal("per-client quota")
	}
	if b.Set(ctx, scope+"all", 239, time.Minute).Err() != nil || !mcpAdmit(ctx, a, scope, "y") || mcpAdmit(ctx, b, scope, "z") {
		t.Fatal("cluster quota")
	}
	if mcpAdmit(ctx, nil, scope, "x") {
		t.Fatal("missing limiter")
	}

	ca, caKey, caPEM, _ := mcpCertificate(t, 1, nil, nil)
	_, _, servPEM, servKey := mcpCertificate(t, 2, ca, caKey)
	leaf, _, leafPEM, leafKey := mcpCertificate(t, 3, ca, caKey)
	pair, e := tls.X509KeyPair(leafPEM, leafKey)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	listen, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := listen.Addr().String()
	_ = listen.Close()
	// The signed authority is a canonical DNS name with an explicit port.
	// Pin its one transport destination inside the disposable guest.
	_, port, e := net.SplitHostPort(addr)
	if e != nil {
		t.Fatal(e)
	}
	host := net.JoinHostPort(probeHost, port)
	origin := "https://" + host
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != host || network != "tcp" {
			return nil, errors.New("unexpected probe destination")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	root, rootKey, _ := ed25519.GenerateKey(nil)
	online, key, _ := ed25519.GenerateKey(nil)
	stream, dep := uuid.NewString(), uuid.NewString()
	cfg := &nbconfig.Config{}
	cfg.Identity.Issuer = "https://issuer.example"
	cfg.Identity.Tenant = "tenant"
	now := time.Now().Unix()
	tools := []string{"list_routes"}
	profile := signedRecord(t, rootKey, "profile", testRecord{"v": 1, "aud": "netbranch-mcp", "catalog": mcpapi.CatalogSHA256(), "client": "agent", "deployment": dep, "epoch": 1, "exp": now + 600, "iat": now - 10, "issuer": cfg.Identity.Issuer, "key": hex.EncodeToString(online), "leaf": deployment.SHA(leaf.Raw), "mode": 1, "origin": origin, "path": "/api/mcp", "policy": 1, "previous": strings.Repeat("0", 64), "stream": stream, "tenant": "tenant", "tools": tools})
	digest := deployment.SHA(profile)
	if e := os.Mkdir(dir+"/ledger", 0700); e != nil {
		t.Fatal(e)
	}
	put("ledger/floor", []byte(digest))
	trust := testRecord{"version": 1, "client": "agent", "subject": subject, "userID": "local", "accountID": "account", "origin": origin, "rootKey": hex.EncodeToString(root), "tenant": "tenant", "deployment": dep, "issuer": cfg.Identity.Issuer, "epoch": 1, "profileSHA256": digest, "mode": 1, "tools": tools, "profileFile": put("profile", profile), "stateFile": dir + "/state", "ledgerDir": dir + "/ledger"}
	listener := mcpapi.Config{Version: 1, ListenAddress: addr, CertFile: put("server.crt", servPEM), KeyFile: put("server.key", servKey), ClientCAFile: put("ca.crt", caPEM), TrustFile: put("trust", mcpBytes(t, trust))}
	h := &managementHAState{authority: authority, redis: a, cluster: "mcp-test", mcpConfigFile: put("listener", mcpBytes(t, listener))}
	s := &BaseServer{Config: cfg, container: map[string]any{}, managementHA: h}
	d := deployment.Profile{Version: 2, DeploymentID: dep, OrganizationID: uuid.NewString(), Issuer: cfg.Identity.Issuer, Tenant: "tenant", MinimumEpoch: 1, MinimumKeyset: deployment.SHA(root), PublicSHA256: deployment.SHA(mcpBytes(t, cfg.Identity)), DashboardStream: uuid.NewString(), CLIStream: uuid.NewString()}
	d.MCPEpoch = 1
	d.MCPSHA256 = deployment.SHA(key.Public().(ed25519.PublicKey))
	cfg.DeploymentFile = put("deployment", mcpBytes(t, d))
	if s.startMCP(ctx) == nil {
		t.Fatal("wrong projection accepted")
	}
	d.MCPSHA256 = digest
	d.MCPEpoch = 2
	cfg.DeploymentFile = put("deployment", mcpBytes(t, d))
	if s.startMCP(ctx) == nil {
		t.Fatal("MCP epoch not bound to the signed profile")
	}
	d.MCPEpoch = 1
	projection := mcpBytes(t, d)
	cfg.DeploymentFile = put("deployment", projection)
	run("INSERT INTO authority_deployment VALUES(true,true,$1)", deployment.SHA(projection))

	// Exercise the real Management auth middleware and route handler. The
	// account test double supplies synthetic route data only for this principal.
	router := mux.NewRouter()
	router.Use(middleware.NewAuthMiddleware(nil, nil, nil, nil, nil, nil, nil).Handler)
	var called atomic.Bool
	am := &mock_server.MockAccountManager{ListRoutesFunc: func(_ context.Context, account, user string) ([]*route.Route, error) {
		if account != "account" || user != "local" {
			return nil, context.Canceled
		}
		called.Store(true)
		return []*route.Route{{ID: "r1", Enabled: true, Metric: 20, Description: "private description"}}, nil
	}}
	routes.AddEndpoints(am, router.PathPrefix("/api").Subrouter())
	Inject(s, router)
	assertion := signedRecord(t, key, "assertion", testRecord{"v": 1, "aud": "netbranch-mcp", "client": "agent", "epoch": 1, "exp": now + 90, "grant": uuid.NewString(), "iat": now, "iss": cfg.Identity.Issuer, "jti": uuid.NewString(), "leaf": deployment.SHA(leaf.Raw), "mode": 1, "profile": digest, "session": uuid.NewString(), "sub": subject, "tenant": "tenant", "tools": tools})
	if e := s.startMCP(ctx); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = h.mcpServer.Close(); s.wg.Wait() }()
	c := &http.Client{Transport: &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}, ServerName: probeHost, MinVersion: tls.VersionTLS13}}, Timeout: 8 * time.Second}
	token := "MCP " + string(assertion)
	seq := 0
	call := func(want int, withdraw bool) {
		t.Helper()
		seq++
		at := time.Now().Unix()
		active, revoked := []string{deployment.SHA(assertion)}, []string{}
		if withdraw {
			active, revoked = revoked, active
		}
		put("state", signedRecord(t, key, "state", testRecord{"v": 1, "active": active, "revoked": revoked, "epoch": 1, "exp": at + 15, "iat": at, "profile": digest, "seq": seq, "stream": stream}))
		payload := mcpBytes(t, testRecord{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": testRecord{
			"name": "list_routes", "arguments": testRecord{}, "_meta": testRecord{
				"io.modelcontextprotocol/protocolVersion":    mcpapi.Protocol,
				"io.modelcontextprotocol/clientCapabilities": testRecord{},
			},
		}})
		r, e := http.NewRequestWithContext(ctx, "POST", origin+"/api/mcp", strings.NewReader(string(payload)))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("MCP-Protocol-Version", mcpapi.Protocol)
		r.Header.Set("Mcp-Method", "tools/call")
		r.Header.Set("Mcp-Name", "list_routes")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Authorization", token)
		resp, e := c.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		raw, e := io.ReadAll(resp.Body)
		if e != nil || resp.StatusCode != want || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "r1") != (want == 200) {
			t.Fatalf("status %d, expected %d or projection wrong", resp.StatusCode, want)
		}
		if want == http.StatusOK {
			var rpc struct {
				Result struct {
					ResultType string `json:"resultType"`
					Content    []struct {
						Type string `json:"type"`
						Text string `json:"text"`
					} `json:"content"`
					Structured map[string]any `json:"structuredContent"`
					IsError    bool           `json:"isError"`
				} `json:"result"`
			}
			var text map[string]any
			if json.Unmarshal(raw, &rpc) != nil || rpc.Result.ResultType != "complete" || rpc.Result.IsError || len(rpc.Result.Content) != 1 ||
				rpc.Result.Content[0].Type != "text" || json.Unmarshal([]byte(rpc.Result.Content[0].Text), &text) != nil || text == nil ||
				!reflect.DeepEqual(text, rpc.Result.Structured) {
				t.Fatal("inconsistent MCP projected result")
			}
		}
	}
	r := httptest.NewRequest("GET", "/api/routes", nil)
	r.Header.Set("Authorization", token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != 401 || called.Load() {
		t.Fatal("MCP credential crossed to Dashboard")
	}
	call(200, false)
	if !called.Load() {
		t.Fatal("REST route skipped")
	}
	run("UPDATE users SET blocked=true")
	call(403, false)
	run("UPDATE users SET blocked=false")
	run("UPDATE authority_bindings SET reconciled=false")
	call(403, false)
	run("UPDATE authority_bindings SET reconciled=true")
	run("UPDATE authority_deployment SET active=false")
	call(403, false)
	run("UPDATE authority_deployment SET active=true")
	call(200, false)
	run("INSERT INTO public.mcp_suspensions(account_id,actor,profile_sha256,operation)VALUES('account','local',$1,$2)", digest, uuid.NewString())
	call(403, false)
	call(401, true)
}
