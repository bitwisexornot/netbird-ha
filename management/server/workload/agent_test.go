// agent_test.go|management/server/workload/agent_test.go|rev 2.1.0
package workload

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrivateAgent(t *testing.T) {
	if !*withDB {
		t.Skip("requires a disposable Linux guest")
	}
	var ip string
	addrs, err := net.InterfaceAddrs()
	must(t, err)
	for _, a := range addrs {
		if v, ok := a.(*net.IPNet); ok && v.IP.To4() != nil && v.IP.IsPrivate() {
			ip = v.IP.String()
			break
		}
	}
	assert(t, ip != "")
	for _, family := range []string{"pat", "setup", "machine"} {
		t.Run(family, func(t *testing.T) {
			ctx := context.Background()
			m := fixtures()
			s := m.makeDuty(family)
			db := databaseFixture(t, m, s.profileHash)
			s.db = db
			s.remote = &stub{db: db, sign: s.signer}
			root, e := os.MkdirTemp("/var/lib/postgresql", "private_agent_")
			must(t, e)
			defer os.RemoveAll(root)
			write := func(name string, data []byte) string {
				f := filepath.Join(root, name)
				must(t, os.WriteFile(f, data, 0600))
				return f
			}
			save := func(name string, data any) string {
				b, e := json.Marshal(data)
				must(t, e)
				return write(name, b)
			}
			l, e := net.Listen("tcp4", ip+":0")
			must(t, e)
			defer l.Close()
			g := &s.cfg.Grant
			g.Origin = "https://private.example:" + dec(int64(l.Addr().(*net.TCPAddr).Port))
			s.cfg.Source = ip
			p := ClientProfile{Version: 2, Binding: m.binding, Address: l.Addr().String(), Source: ip, Journal: filepath.Join(root, "operation.json")}
			issueDeviceTLS(t, m, s, &p, write)
			if family == "setup" {
				partner := m.makeDuty("machine")
				partner.db = db
				partner.profileHash = s.profileHash
				partner.cfg.Grant.ID = g.Link
				partner.cfg.Grant.Link = g.ID
				registerSponsor(t, partner)
				must(t, partner.Import(ctx))
			}
			p.Grant = *g
			if family != "machine" {
				key, e := ecdh.X25519().NewPrivateKey(random())
				must(t, e)
				p.RecipientFile = write("recipient", key.Bytes())
				in := issuance{*g, p.Binding, raw.EncodeToString(key.PublicKey().Bytes()), write("pepper", s.pepper), filepath.Join(root, "delivery.json")}
				file := save("provision.json", in)
				must(t, Provision(file))
				assert(t, Provision(file) != nil)
				data, e := os.ReadFile(in.Output)
				must(t, e)
				var out struct {
					Delivery *Envelope
					Verifier string
				}
				must(t, json.Unmarshal(data, &out))
				s.cfg.Verifier = out.Verifier
				p.Delivery = out.Delivery
			}
			registerSponsor(t, s)
			must(t, s.Import(ctx))
			config, e := s.tlsConfig()
			must(t, e)
			server := &http.Server{Handler: s, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second, WriteTimeout: 6 * time.Second}
			served := make(chan error, 1)
			go func() { served <- server.Serve(tls.NewListener(l, config)) }()
			defer func() {
				_ = server.Close()
				if err := <-served; err != http.ErrServerClosed {
					t.Errorf("agent listener: %v", err)
				}
			}()
			for n, action := range families[family].Actions {
				p.Journal = filepath.Join(root, "operation"+dec(int64(n)))
				file := save("client.json", p)
				t.Log("request", action)
				r, e := Act(ctx, file, action)
				must(t, e)
				assert(t, r.Outcome == "committed" && r.Until > 0)
				if family == "pat" {
					assert(t, r.Online != nil && *r.Online)
				}
				status, e := Act(ctx, file, "status")
				must(t, e)
				assert(t, status.Outcome == "committed" && status.Operation == r.Operation && status.Until == 0 && status.Online == nil)
			}
		})
	}
}

// Each duty has its own local client and server certificates. The paired
// test uses the same TLS setup as the standalone client regression.
func issueDeviceTLS(t *testing.T, m material, s *Gateway, p *ClientProfile, write func(string, []byte) string) {
	t.Helper()
	g := &s.cfg.Grant
	family := g.Family
	caKey := ed25519.NewKeyFromSeed(random())
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	ca.Subject.CommonName = "test CA"
	caDer, e := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	must(t, e)
	p.CAFile = write("ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDer}))
	s.cfg.ClientCAFile = p.CAFile
	pair := func(name string, k ed25519.PrivateKey, usage x509.ExtKeyUsage) (string, string, string) {
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(usage) + 2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, DNSNames: []string{"private.example"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		der, e := x509.CreateCertificate(rand.Reader, c, ca, k.Public(), caKey)
		must(t, e)
		seed, e := x509.MarshalPKCS8PrivateKey(k)
		must(t, e)
		return write(name+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: seed})), digest(der)
	}
	p.CertFile, p.KeyFile, g.DeviceLeaf = pair("device", m.sign, x509.ExtKeyUsageClientAuth)
	s.cfg.CertFile, s.cfg.KeyFile, s.cfg.Leaf = pair("gateway", ed25519.NewKeyFromSeed(random()), x509.ExtKeyUsageServerAuth)
	p.GatewayLeaf = s.cfg.Leaf
	if family != "pat" {
		p.PeerFile = write("peer", m.peer.Bytes())
	}
}
