// epoch_test.go|proxy/internal/resource/epoch_test.go|rev 4.0.0
package resource

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	_ "embed"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
)

//go:embed epoch.sql
var epochSQL string

var epochPG = flag.Bool("epoch-local-pg", false, "requires private disposable nbha_epoch_v4_test cluster with epoch_include.conf marker")

// TestSharedEpoch uses real client-certificate PostgreSQL sessions on an isolated
// guest subnet. It never writes host credentials or acquires production grants.
func TestSharedEpoch(t *testing.T) {
	if !*epochPG {
		t.Skip("requires a disposable PostgreSQL cluster")
	}
	db, err := sql.Open("pgx", "host=/var/run/postgresql dbname=nbha_epoch_v4_test sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	exec := func(q string, args ...any) { t.Helper(); _, e := db.Exec(q, args...); check(e) }
	cwd, err := os.Getwd()
	check(err)
	data := filepath.Join(cwd, "data")
	var directory string
	check(db.QueryRow("SHOW data_directory").Scan(&directory))
	marker := filepath.Join(data, "epoch_include.conf")
	raw, e := os.ReadFile(marker)
	if e != nil || string(raw) != "# isolated epoch trial\n" || directory != data || os.Geteuid() == 0 {
		t.Fatal("disposable fixture required")
	}
	put := func(name, kind string, body []byte) string {
		path := filepath.Join(data, name)
		file, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		check(e)
		check(pem.Encode(file, &pem.Block{Type: kind, Bytes: body}))
		check(file.Close())
		return path
	}
	now := time.Now().Truncate(time.Second)
	newCert := func(id int64, name string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: name}, SerialNumber: big.NewInt(id), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	}
	root := newCert(1, "test issuer")
	root.IsCA, root.BasicConstraintsValid = true, true
	root.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	pub, sign, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, sign)
	check(err)
	root, err = x509.ParseCertificate(der)
	check(err)
	ca := put("issuer.pem", "CERTIFICATE", der)
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(51), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, root, sign)
	check(err)
	issue := func(cert *x509.Certificate, stem string) (string, string, string) {
		public, key, e := ed25519.GenerateKey(rand.Reader)
		check(e)
		wire, e := x509.CreateCertificate(rand.Reader, cert, root, public, sign)
		check(e)
		secret, e := x509.MarshalPKCS8PrivateKey(key)
		check(e)
		return put(stem+".pem", "CERTIFICATE", wire), put(stem+".key", "PRIVATE KEY", secret), deployment.SHA(wire)
	}
	server := newCert(2, "primary.example")
	server.DNSNames = []string{"primary.example"}
	server.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	_, _, serverDigest := issue(server, "epoch-server")
	client := newCert(3, "nb_epoch_one")
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	leaf, key, clientDigest := issue(client, "epoch-client")
	c := EpochDatabase{Name: "nbha_epoch_v4_test", User: "nb_epoch_one", TLS: transport.Config{
		Address: "10.79.1.2:5432", SourceIP: "10.79.1.3", Host: "primary.example:5432",
		CAFile: ca, CRLFile: put("issuer.crl", "X509 CRL", crl), CRLFloor: 51, CertFile: leaf, KeyFile: key,
		ClientSHA256: clientDigest, ServerSHA256: serverDigest,
	}}
	check(os.WriteFile(marker, []byte(`ssl=on
ssl_min_protocol_version='TLSv1.3'
ssl_cert_file='epoch-server.pem'
ssl_key_file='epoch-server.key'
ssl_ca_file='issuer.pem'
ssl_crl_file='issuer.crl'
`), 0600))
	exec("SELECT pg_reload_conf()")
	exec(`CREATE ROLE nb_epoch_one LOGIN NOINHERIT;
        CREATE TABLE public.authority_site(singleton boolean,version int,tenant text,issuer text,jwks_epoch bigint,jwks_sha256 text);
        CREATE TABLE public.authority_deployment(id boolean,active boolean,deployment_id uuid,organization_id uuid);`)
	exec(`CREATE ROLE nb_epoch_owner NOLOGIN NOINHERIT;
        CREATE SCHEMA nb_epoch_tls;
        REVOKE ALL ON SCHEMA nb_epoch_tls FROM PUBLIC;
        CREATE EXTENSION sslinfo WITH SCHEMA nb_epoch_tls;
        REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA nb_epoch_tls FROM PUBLIC;
        GRANT USAGE ON SCHEMA nb_epoch_tls TO nb_epoch_owner;
        GRANT EXECUTE ON FUNCTION nb_epoch_tls.ssl_is_used(), nb_epoch_tls.ssl_version(),
          nb_epoch_tls.ssl_client_cert_present(), nb_epoch_tls.ssl_client_serial() TO nb_epoch_owner;
        GRANT CREATE ON DATABASE nbha_epoch_v4_test TO nb_epoch_owner;
        GRANT SELECT ON public.authority_site,public.authority_deployment TO nb_epoch_owner;
        SET ROLE nb_epoch_owner`)
	exec(epochSQL)
	exec(`RESET ROLE; REVOKE CREATE ON DATABASE nbha_epoch_v4_test FROM nb_epoch_owner`)
	p := resourcegate.Policy{Deployment: uuid.NewString(), Org: uuid.NewString(), Resource: uuid.NewString(), Proxy: "arm-a", Issuer: "https://auth.example"}
	digest := deployment.SHA([]byte("first"))
	exec("INSERT INTO public.authority_site VALUES(TRUE,2,'tenant',$1,11,$2)", p.Issuer, digest)
	exec("INSERT INTO public.authority_deployment VALUES(TRUE,TRUE,$1,$2)", p.Deployment, p.Org)
	exec(`INSERT INTO nb_resource_epoch.readers VALUES('nb_epoch_one'::regrole,'nb_epoch_one',3,$1,$2,$3,$4,now()+interval '1 hour',TRUE)`,
		p.Deployment, p.Org, p.Resource, p.Proxy)
	exec(`GRANT USAGE ON SCHEMA nb_resource_epoch TO nb_epoch_one;
          GRANT EXECUTE ON FUNCTION nb_resource_epoch.matches(uuid,uuid,uuid,text,text,text,bigint,text) TO nb_epoch_one`)
	epochs, err := connectEpochs(c, p, "tenant")
	check(err)
	ctx := context.Background()
	expect := func(epoch int64, hash string, ok bool) {
		t.Helper()
		if (epochs.AcceptEpoch(ctx, p.Issuer, epoch, hash) == nil) != ok {
			t.Fatalf("epoch %d expected admission %v", epoch, ok)
		}
	}
	expect(11, digest, true)
	expect(11, deployment.SHA(nil), false)
	expect(12, digest, false)
	exec("UPDATE public.authority_site SET jwks_epoch=12")
	expect(11, digest, false)
	expect(12, digest, true)
	exec("UPDATE public.authority_site SET jwks_epoch=11")
	expect(12, digest, false)
	exec("UPDATE public.authority_site SET jwks_epoch=12")
	exec("UPDATE public.authority_deployment SET active=false")
	expect(12, digest, false)
	exec("UPDATE public.authority_deployment SET active=true")
	exec("GRANT UPDATE ON public.authority_site TO nb_epoch_one")
	expect(12, digest, false)
	exec("REVOKE UPDATE ON public.authority_site FROM nb_epoch_one")
	expect(12, digest, true)
	exec("UPDATE nb_resource_epoch.readers SET client_serial=4")
	expect(12, digest, false)
	exec("UPDATE nb_resource_epoch.readers SET client_serial=3,valid_until=clock_timestamp()")
	expect(12, digest, false)
	exec("UPDATE nb_resource_epoch.readers SET valid_until=now()+interval '1 hour', enabled=false")
	expect(12, digest, false)
}
