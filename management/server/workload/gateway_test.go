// gateway_test.go|management/server/workload/gateway_test.go|rev 4.0.0
package workload

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"database/sql"

	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/netbirdio/netbird/management/server/deployment"
	"github.com/netbirdio/netbird/management/server/issuerstate"
	"github.com/netbirdio/netbird/management/server/issuerstate/transport"
)

func assert(t *testing.T, v bool) {
	t.Helper()
	if !v {
		t.Fatal("unexpected result")
	}
}
func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func uid() string { return uuid.NewString() }
func key() string { return hex.EncodeToString(random()) }

type material struct {
	sign                     ed25519.PrivateKey
	peer                     *ecdh.PrivateKey
	binding                  Binding
	target, subject, account string
}

func fixtures() material {
	p, _ := ecdh.X25519().NewPrivateKey(random())
	return material{ed25519.NewKeyFromSeed(random()), p, Binding{uid(), uid(), "https://issuer.example", uid(), 1}, uid(), uid(), uid()}
}
func (m material) makeDuty(f string) *Gateway {
	now := time.Now().UnixMilli()
	g := Grant{Family: f, ID: uid(), Subject: m.subject, SubjectRevision: 1, Account: m.account, LocalAccount: "local-account",
		Target: m.target, Revision: 7, Origin: "https://private.example:8050", DeviceKey: raw.EncodeToString(m.sign.Public().(ed25519.PublicKey)), DeviceLeaf: key(),
		VerifierBinding: key(), Staged: now - 5000, Expires: now + 500000, Method: "POST", Path: "/private/v2/" + f,
		Rights: Rights{1, []string{"setup.redeem"}, []string{}, []string{}, []int{}, []string{}}}
	if f == "pat" {
		g.Path = "/private/v2/peer-status/" + m.target
		g.Method = "GET"
		g.LocalTarget = "peer-1"
		g.Rights.Permissions = []string{"peer.status.read"}
	} else {
		g.PeerKey = raw.EncodeToString(m.peer.PublicKey().Bytes())
	}
	if f == "machine" {
		g.LeaseCap = 4000
		g.Rights = Rights{1, []string{"machine.connect"}, []string{"10.101.2.2/32"}, []string{uid()}, []int{443}, []string{"tcp"}}
	}
	if f == "setup" {
		g.Link = uid()
	}
	return &Gateway{binding: m.binding, cfg: duty{Executor: "postgres", Posture: key(), Grant: g, Arm: "A", StepUp: key(), Policy: key(), ReviewA: uid(), ReviewB: uid(), KeyID: uid()},
		validUntil: now + 700000, signer: signer{ed25519.NewKeyFromSeed(random()), key(), 5000, 5000}, packetHash: key(), profileHash: key(), pepper: random(),
		challengeKey: random(), current: func() bool { return true }}
}
func newOperation(g Grant, action string) Operation {
	return Operation{ID: uid(), Credential: g.ID, Revision: g.Revision, Action: action}
}
func TestChallengeRecipientAndExpiry(t *testing.T) {
	m := fixtures()
	for _, f := range []string{"machine", "setup", "pat"} {
		s := m.makeDuty(f)
		g := s.cfg.Grant
		now := time.Now().UnixMilli()
		assert(t, g.valid(now))
		op := newOperation(g, families[f].Actions[0])
		op.Nonce = key()
		op.Expires = now + 3000
		if f != "pat" {
			priv, e := op.ephemeral(s.challengeKey)
			must(t, e)
			op.GatewayPeer = raw.EncodeToString(priv.PublicKey().Bytes())
		}
		p, e := op.sign(m.binding, g, m.sign, m.peer)
		must(t, e)
		assert(t, p.verify(m.binding, g, s.challengeKey, now))
		assert(t, !p.verify(m.binding, g, s.challengeKey, op.Expires))
		other := g
		other.Target = uid()
		assert(t, !p.verify(m.binding, other, s.challengeKey, now))
		other = g
		other.DeviceLeaf = key()
		assert(t, !p.verify(m.binding, other, s.challengeKey, now))
		if f != "pat" {
			p.Peer = raw.EncodeToString(random())
			assert(t, !p.verify(m.binding, g, s.challengeKey, now))
		}
		p.Operation.Nonce = key()
		assert(t, !p.verify(m.binding, g, s.challengeKey, now))
		d, e := s.signer.prepare(m.binding, g, op, Head{3, key(), now + 3500}, now)
		must(t, e)
		yes, no := true, false
		result := decision{transport.Evidence{}, "", 1, uid(), op.ID, &yes, &no, now + 2000, d.Expected, g.Revision}
		body, _ := json.Marshal(result)
		_, e = d.verify(body, g, op, now)
		must(t, e)
		_, e = d.verify(body, g, op, now+2000)
		assert(t, e != nil)
		for _, bad := range [][]byte{
			bytes.Replace(body, []byte("false"), []byte("true"), 1), bytes.Replace(body, []byte("false"), []byte("null"), 1),
			bytes.Replace(body, []byte(d.Expected), []byte(key()), 1), bytes.Replace(body, []byte(op.ID), []byte(uid()), 1),
			bytes.Replace(body, []byte("{"), []byte("{\"protocol\":1,"), 1),
		} {
			_, e = d.verify(bad, g, op, now)
			assert(t, e != nil)
		}
	}
}
func TestRecipientEnvelope(t *testing.T) {
	m := fixtures()
	s := m.makeDuty("setup")
	g := s.cfg.Grant
	k, e := ecdh.X25519().NewPrivateKey(random())
	must(t, e)
	box, tag, e := seal(m.binding, g, k.PublicKey().Bytes(), s.pepper)
	must(t, e)
	secret, e := box.open(m.binding, g, k.Bytes())
	must(t, e)
	assert(t, tag == hex.EncodeToString(verifyTag(s.pepper, g, secret)))
	_, e = box.open(m.binding, g, random())
	assert(t, e != nil)
	g.Link = uid()
	_, e = box.open(m.binding, g, k.Bytes())
	assert(t, e != nil)
}
func TestDistinctApprovals(t *testing.T) {
	m := fixtures()
	a := activation{protocol, m.binding.Deployment, m.binding.Stream, 1, time.Now().Unix() + 3600, map[string]scope{}, map[string]string{}}
	for f, r := range families {
		a.Scopes[f] = scope{f, issuerPath, r.Port, audience, r.Actions, 5, 5, key(), key(), key(), key(), key(), key(), key(), key(), 1, m.account}
		a.Gates[r.Gate] = key()
	}
	p := deployment.Profile{DeploymentID: m.binding.Deployment, CLIStream: m.binding.Stream}
	now := time.Now().Unix()
	assert(t, !a.check(p, map[string]bool{}, now))
	a.Gates["N4"] = key()
	assert(t, a.check(p, map[string]bool{}, now))
	v := a.Scopes["setup"]
	v.Signer = a.Scopes["pat"].Signer
	a.Scopes["setup"] = v
	assert(t, !a.check(p, map[string]bool{}, now))
}

var withDB = flag.Bool("private-v2-db", false, "run in the disposable PostgreSQL guest as its system test custodian")

func databaseFixture(t *testing.T, m material, profile string) *sql.DB {
	return newDatabaseFixture(t, m, profile, true)
}
func newDatabaseFixture(t *testing.T, m material, profile string, seed bool) *sql.DB {
	t.Helper()
	if !*withDB {
		t.Skip("requires private-v2-db in isolated QEMU guest")
	}
	data, err := os.ReadFile("/sys/class/dmi/id/sys_vendor")
	must(t, err)
	assert(t, strings.Contains(strings.ToLower(string(data)), "qemu"))
	name := "private_v2_" + hex.EncodeToString(random()[:8])
	const dsn = "host=/var/run/postgresql user=postgres sslmode=disable dbname="
	admin, err := sql.Open("pgx", dsn+"postgres")
	must(t, err)
	_, err = admin.Exec("CREATE DATABASE " + name)
	must(t, err)
	db, err := sql.Open("pgx", dsn+name)
	must(t, err)
	t.Cleanup(func() { db.Close(); _, e := admin.Exec("DROP DATABASE " + name); admin.Close(); must(t, e) })
	_, err = db.Exec(`CREATE TABLE authority_site(version int,issuer text,singleton bool);
 CREATE TABLE accounts(id text PRIMARY KEY);
 CREATE TABLE authority_deployment(id bool,active bool,config_digest text,deployment_id uuid,organization_id uuid,cli_stream uuid,dashboard_stream uuid);
 CREATE TABLE users(id text PRIMARY KEY,account_id text,blocked bool,pending_approval bool,is_service_user bool,role text);
 CREATE TABLE authority_bindings(subject uuid PRIMARY KEY,account_id text,user_id text,disabled bool,conflicted bool,approved_role text);
 CREATE TABLE authority_groups(group_id text PRIMARY KEY,account_id text,label text);
 CREATE TABLE peers(id text PRIMARY KEY,key text,user_id text,account_id text);
 CREATE TABLE authority_leases(peer_key text, subject uuid);
 CREATE VIEW authority_live_peers AS SELECT id AS peer_id,key AS peer_key,account_id,clock_timestamp()+interval '15s' AS deadline FROM peers;
 INSERT INTO authority_site VALUES(2,'https://issuer.example',true);
 INSERT INTO accounts VALUES('local-account');
 INSERT INTO users VALUES('local-user','local-account',false,false,false,'user');
 INSERT INTO peers VALUES('peer-1','aHVtYW4=','local-user','local-account');`)
	must(t, err)
	// The current migration retires unbound leases and fences unresolved admissions.
	_, err = db.Exec(`ALTER TABLE authority_site ADD COLUMN jwks_epoch bigint DEFAULT 1, ADD COLUMN jwks_sha256 text;
        ALTER TABLE authority_leases ADD COLUMN account_id text, ADD COLUMN deadline timestamptz, ADD COLUMN revision bigint,
        ADD COLUMN dirty boolean, ADD COLUMN withdrawn_at bigint;
        ALTER TABLE accounts ADD COLUMN network_serial bigint;
        CREATE TABLE authority_notifications(account_id text PRIMARY KEY,revision bigint);
        CREATE TABLE authority_receipts(subject uuid,token_sha256 text,peer_key text,outcome text,resolved_at timestamptz);`)
	must(t, err)
	_, err = db.Exec(issuerstate.Schema)
	must(t, err)
	_, err = db.Exec(migration)
	must(t, err)
	_, err = db.Exec(sponsorMigration)
	must(t, err)
	_, err = db.Exec("INSERT INTO authority_bindings VALUES($1,'local-account','local-user',false,false,'user')", m.subject)
	must(t, err)
	b := m.binding
	_, err = db.Exec("INSERT INTO authority_deployment VALUES(true,true,$1,$2,$3,$4,null)", profile, b.Deployment, b.Org, b.Stream)
	must(t, err)
	if !seed {
		return db
	}
	_, err = db.Exec(`INSERT INTO issuer_scope(stream_id,deployment_id,org_id,issuer,audience,epoch,cursor,head_cursor,digest,head_digest,
 issued_ms,expires_ms,deadline,acknowledged,blocked)
 SELECT $1,$2,$3,$4,'netbird-cli',1,4,4,$5,$5,n,n+15000,clock_timestamp()+interval '15s',4,false
 FROM (SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint n) k`, b.Stream, b.Deployment, b.Org, b.Issuer, key())
	must(t, err)
	// Only the explicitly seeded positive case has a live interactive
	// generation. The separate sponsor-only fixture retains zero logins.
	token, entitlement := key(), key()
	_, err = db.Exec(`INSERT INTO issuer_subject(stream_id,subject,revision,digest,complete,mapped)
       VALUES($1,$2,1,$3,true,true)`, b.Stream, m.subject, entitlement)
	must(t, err)
	_, err = db.Exec(`INSERT INTO issuer_generation(stream_id,correlation,subject,revision,entitlement,horizon_ms,complete)
       VALUES($1,$2,$3,1,$4,floor(extract(epoch FROM clock_timestamp())*1000)::bigint+60000,true)`,
		b.Stream, token, m.subject, entitlement)
	must(t, err)
	_, err = db.Exec(`INSERT INTO authority_leases(peer_key,subject,issuer_stream_id,issuer_revision,issuer_token,issuer_signer,issuer_peer_sha256)
       SELECT key,$1,$2,1,$3,$4,encode(sha256(convert_to('netbird-ha/v1/resource-peer','UTF8') ||
          decode('00','hex') || decode(key,'base64')),'hex') FROM peers WHERE id='peer-1'`,
		m.subject, b.Stream, token, key())
	must(t, err)
	return db
}

type stub struct {
	db    *sql.DB
	count atomic.Int32
	fail  bool
	sign  signer
}

func (x *stub) PostEvidence(ctx context.Context, path string, wire []byte) ([]byte, transport.Evidence, error) {
	data, err := x.Post(ctx, path, wire)
	return data, transport.Evidence{Signature: raw.EncodeToString(append(random(), random()...)), ClientSHA256: x.sign.Leaf, SigningSHA256: key()}, err
}

func (x *stub) Post(ctx context.Context, path string, wire []byte) ([]byte, error) {
	if path == lookupPath {
		var req lookupRequest
		if transport.Decode(wire, &req) != nil || req.Protocol != 2 {
			return nil, errDenied
		}
		now := time.Now().UnixMilli()
		return json.Marshal(ownerReceipt{lookupRequest: req, Revision: 7, ID: uid(), Recorded: now - 1, Issued: now, Expires: now + 4000, Audit: key(), Disposition: "approved"})
	}
	if path != issuerPath {
		return nil, errDenied
	}
	x.count.Add(1)
	if x.fail {
		return nil, errDenied
	}
	fields := map[string]any{}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.UseNumber()
	if d.Decode(&fields) != nil {
		return nil, errDenied
	}
	pub := bytes64(fields["management_key"].(string), 32)
	sig := bytes64(fields["management_signature"].(string), 64)
	delete(fields, "management_key")
	delete(fields, "management_signature")
	fields["management_key_sha256"] = digest(pub)
	if !ed25519.Verify(pub, transcript(fields, x.sign.Leaf), sig) {
		return nil, errDenied
	}
	body, _ := json.Marshal(fields)
	var h string
	e := x.db.QueryRowContext(ctx, `SELECT encode(sha256(convert_to(jsonb_build_array('credential/v1',$1::text,$2::jsonb)::text,'UTF8')),'hex')`, x.sign.Leaf, string(body)).Scan(&h)
	if e != nil {
		return nil, e
	}
	return json.Marshal(map[string]any{"decision_id": uid(), "protocol": 1, "operation_id": fields["operation_id"], "allowed": true, "recovered": false,
		"request_sha256": h, "revision": fields["revision"], "expires_ms": fields["management_expires_ms"]})
}

func TestWorkloadWriter(t *testing.T) {
	ctx := context.Background()
	m := fixtures()
	profile := key()
	db := databaseFixture(t, m, profile)
	ma, su, pa := m.makeDuty("machine"), m.makeDuty("setup"), m.makeDuty("pat")
	su.cfg.Grant.Link = ma.cfg.Grant.ID
	ma.cfg.Grant.Link = su.cfg.Grant.ID
	secret := random()
	for _, s := range []*Gateway{ma, su, pa} {
		s.db = db
		s.profileHash = profile
		s.remote = &stub{db: db, sign: s.signer}
		if s != ma {
			s.cfg.Verifier = hex.EncodeToString(verifyTag(s.pepper, s.cfg.Grant, secret))
		}
		must(t, s.Import(ctx))
		assert(t, s.Import(ctx) != nil)
	}
	prove := func(s *Gateway, action string) Proof {
		t.Log(action)
		op, e := s.challenge(ctx, newOperation(s.cfg.Grant, action))
		must(t, e)
		p, e := op.sign(m.binding, s.cfg.Grant, m.sign, m.peer)
		must(t, e)
		return p
	}
	_, e := ma.challenge(ctx, newOperation(ma.cfg.Grant, "machine_connect"))
	assert(t, e != nil)
	_, e = ma.challenge(ctx, newOperation(ma.cfg.Grant, "machine_enroll"))
	assert(t, e != nil)
	stale := prove(su, "setup_redeem")
	su.current = func() bool { return false }
	_, e = su.use(ctx, stale, secret)
	assert(t, e != nil && su.remote.(*stub).count.Load() == 0)
	su.current = func() bool { return true }
	bad := prove(su, "setup_redeem")
	_, e = su.use(ctx, bad, random())
	assert(t, e != nil)
	_, e = su.use(ctx, bad, secret)
	assert(t, e != nil)
	p := prove(su, "setup_redeem")
	var wg sync.WaitGroup
	var n atomic.Int32
	for range 2 {
		wg.Go(func() {
			if _, e := su.use(ctx, p, secret); e == nil {
				n.Add(1)
			}
		})
	}
	wg.Wait()
	assert(t, n.Load() == 1 && su.remote.(*stub).count.Load() == 1)
	r, e := su.status(ctx, p.Operation.ID)
	must(t, e)
	assert(t, r.Outcome == "committed" && r.Until == 0)
	_, e = su.challenge(ctx, newOperation(su.cfg.Grant, "setup_redeem"))
	assert(t, e != nil)
	_, e = ma.use(ctx, prove(ma, "machine_enroll"), nil)
	must(t, e)
	_, e = ma.use(ctx, prove(ma, "machine_connect"), nil)
	must(t, e)
	// A targeted JWT signer withdrawal must leave all three independently
	// enrolled families intact. A peer fence below must still retire its owner.
	_, e = db.Exec("INSERT INTO issuer_fence(stream_id,scope,target,reason,revision) VALUES($1,'signer',$2,'signer_withdrawn',1)", m.binding.Stream, key())
	must(t, e)
	var retired int
	must(t, db.QueryRow("SELECT count(*) FROM credential_v2.retired").Scan(&retired))
	assert(t, retired == 0)
	r, e = pa.use(ctx, prove(pa, "pat_access"), secret)
	must(t, e)
	assert(t, r.Online != nil && *r.Online)
	pa.remote.(*stub).fail = true
	failed := prove(pa, "pat_access")
	_, e = pa.use(ctx, failed, secret)
	assert(t, e != nil)
	r, e = pa.status(ctx, failed.Operation.ID)
	must(t, e)
	assert(t, r.Outcome == "unconfirmed" && r.Online == nil && r.Until == 0)
	must(t, pa.reconcile(ctx, r))
	var recovered int
	must(t, db.QueryRow(`SELECT count(*) FROM credential_v2.owner_history WHERE local_outcome='unconfirmed' AND disposition='approved'`).Scan(&recovered))
	assert(t, recovered == 1)
	_, e = pa.challenge(ctx, newOperation(pa.cfg.Grant, "pat_access"))
	assert(t, e != nil)
	_, e = db.Exec("INSERT INTO issuer_fence(stream_id,scope,target,subject,reason) VALUES($1,'peer',$2,$3,'peer_withdrawn')", m.binding.Stream, ma.cfg.Grant.peer(), m.subject)
	must(t, e)
	_, e = ma.challenge(ctx, newOperation(ma.cfg.Grant, "machine_connect"))
	assert(t, e != nil)
	var live int
	must(t, db.QueryRow("SELECT count(*) FROM credential_v2.machine_epochs").Scan(&live))
	assert(t, live == 0)
}
