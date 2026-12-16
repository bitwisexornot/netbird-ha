// live_test.go|management/server/workload/live_test.go|rev 4.0.0
package workload

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

// Isolated guest integration. The test account owns a disposable database
// and an empty protected directory. Never point this at a site deployment.
var liveProfile = flag.String("private-v2-live", "", "ephemeral guest init.json or apply.json")

type liveFixture struct {
	Binding Binding
	Subject string
	Device  []byte
	Peer    []byte
	Grants  map[string]Grant
}

func TestLiveCredential(t *testing.T) {
	if *liveProfile == "" || !*withDB {
		t.Skip("requires disposable private issuer in guest")
	}
	data, e := os.ReadFile("/sys/class/dmi/id/sys_vendor")
	must(t, e)
	assert(t, strings.Contains(strings.ToLower(string(data)), "qemu"))
	base := filepath.Dir(*liveProfile)
	local := func(name string) string { return filepath.Join(base, name) }
	load := func(path string, value any) {
		data, e := transport.ReadFile(path, true)
		must(t, e)
		must(t, json.Unmarshal(data, value))
	}
	save := func(name string, value any) {
		data, e := json.Marshal(value)
		must(t, e)
		must(t, newFile(local(name), data))
	}
	var fixture liveFixture
	if filepath.Base(*liveProfile) == "init.json" {
		load(*liveProfile, &fixture)
		assert(t, fixture.Binding.valid() && id(fixture.Subject))
		m := fixtures()
		m.binding = fixture.Binding
		m.subject = fixture.Subject
		fixture.Device = m.sign.Seed()
		fixture.Peer = m.peer.Bytes()
		fixture.Grants = map[string]Grant{}
		rows := map[string]map[string]string{}
		ids := map[string]string{"machine": uid(), "setup": uid(), "pat": uid()}
		for _, f := range []string{"machine", "setup", "pat"} {
			g := m.makeDuty(f).cfg.Grant
			g.Revision = 1
			g.ID = ids[f]
			if f == "machine" {
				g.Link = ids["setup"]
			}
			if f == "setup" {
				g.Link = ids["machine"]
			}
			assert(t, g.valid(time.Now().UnixMilli()))
			fixture.Grants[f] = g
			proof, scope := g.commitments(m.binding)
			rows[f] = map[string]string{"id": g.ID, "peer": g.peer(), "link": g.Link, "proof": proof, "scope": scope}
		}
		save("device.json", fixture)
		save("output.json", rows)
		return
	}
	assert(t, filepath.Base(*liveProfile) == "apply.json")
	var rollout struct {
		Cursor int64
		Digest string
		Reader transport.Config
		Duties map[string]struct {
			Transport transport.Config
			Seed      string
			Policy    string
		}
	}
	load(*liveProfile, &rollout)
	load(local("device.json"), &fixture)
	assert(t, rollout.Cursor > 0 && pin(rollout.Digest) && len(rollout.Duties) == 3)
	m := fixtures()
	m.binding = fixture.Binding
	m.subject = fixture.Subject
	m.sign = ed25519.NewKeyFromSeed(fixture.Device)
	m.peer, e = ecdh.X25519().NewPrivateKey(fixture.Peer)
	must(t, e)
	profile := key()
	db := newDatabaseFixture(t, m, profile, false)
	b := m.binding
	keys := key()
	_, e = db.Exec("UPDATE authority_site SET issuer=$1,jwks_sha256=$2", b.Issuer, keys)
	must(t, e)
	reader := issuerstate.Config{Transport: rollout.Reader, Scope: issuerstate.Scope{Protocol: 1, StreamID: b.Stream, DeploymentID: b.Deployment, OrgID: b.Org, Issuer: b.Issuer, Audience: "netbranch-cli", Epoch: b.Epoch}, UncertaintyMS: 500, FloorFile: local("reader-floor.json")}
	save("reader-floor.json", issuerstate.Floor{Scope: reader.Scope, DeploymentSHA256: profile, MinimumDigest: issuerstate.Zero, MinimumEpoch: 1, MinimumKeyset: keys, ValidUntil: time.Now().Add(3 * time.Minute).UnixMilli()})
	for _, f := range []string{"machine", "setup", "pat"} {
		g := fixture.Grants[f]
		x := issuerstate.Sponsor{ID: g.ID, Subject: g.Subject, Revision: g.Revision, Policy: rollout.Duties[f].Policy}
		if f != "pat" {
			peer := g.peer()
			x.Peer = &peer
		}
		reader.Sponsors = append(reader.Sponsors, x)
	}
	must(t, issuerstate.Run(t.Context(), db, reader, "init"))
	refresh := func() {
		t.Helper()
		for i := 1; i <= 3; i++ {
			err := issuerstate.Run(t.Context(), db, reader, "once")
			if err == nil {
				return
			}
			if err != issuerstate.ErrUnavailable || i == 3 {
				t.Fatal("reader refresh", err)
			}
			t.Log("temporary feed interruption, resuming original reader operation")
			time.Sleep(250 * time.Millisecond)
		}
	}
	refresh()
	var active, gen, subjects int
	must(t, db.QueryRow("SELECT (SELECT count(*) FROM issuer_live_sponsor),(SELECT count(*) FROM issuer_generation WHERE subject=$1),(SELECT count(*) FROM issuer_subject WHERE subject=$1 AND mapped)", m.subject).Scan(&active, &gen, &subjects))
	t.Log("live sponsored credentials, sponsor generations, mapped login subjects", active, gen, subjects)
	assert(t, active == 3 && gen == 0 && subjects == 0)
	secrets := map[string][]byte{}
	gateways := map[string]*Gateway{}
	ctx := context.Background()
	for _, f := range []string{"machine", "setup", "pat"} {
		cfg := rollout.Duties[f]
		t.Log("preparing", f)
		seed, e := hex.DecodeString(cfg.Seed)
		must(t, e)
		assert(t, len(seed) == 32)
		s := m.makeDuty(f)
		s.cfg.Grant = fixture.Grants[f]
		s.cfg.Policy = cfg.Policy
		s.signer = signer{ed25519.NewKeyFromSeed(seed), cfg.Transport.ClientSHA256, 5000, 5000}
		s.db = db
		s.profileHash = profile
		s.remote, e = transport.New(cfg.Transport)
		must(t, e)
		if f != "machine" {
			secrets[f] = random()
			s.cfg.Verifier = hex.EncodeToString(verifyTag(s.pepper, s.cfg.Grant, secrets[f]))
		}
		must(t, s.Import(ctx))
		gateways[f] = s
	}
	apply := func(f, action string) {
		refresh()
		t.Log("requesting", action)
		s := gateways[f]
		op, e := s.challenge(ctx, newOperation(s.cfg.Grant, action))
		must(t, e)
		proof, e := op.sign(m.binding, s.cfg.Grant, m.sign, m.peer)
		must(t, e)
		started := time.Now()
		result, e := s.use(ctx, proof, secrets[f])
		if e != nil {
			var reserved, uncertain, live int
			must(t, db.QueryRow(`SELECT
				(SELECT count(*) FROM credential_v2.operations WHERE operation=$1),
				(SELECT count(*) FROM credential_v2.operations WHERE operation=$1 AND outcome='unconfirmed'),
				(SELECT count(*) FROM issuer_live_scope)`, op.ID).Scan(&reserved, &uncertain, &live))
			t.Log("use milliseconds, reserved, unconfirmed, live scopes", time.Since(started).Milliseconds(), reserved, uncertain, live)
		}
		must(t, e)
		assert(t, result.Outcome == "committed" && result.Until > time.Now().UnixMilli())
		if f == "pat" {
			assert(t, result.Online != nil && !*result.Online)
		}
		_, e = s.use(ctx, proof, secrets[f])
		assert(t, e != nil)
		t.Log("committed and replay rejected", action)
	}
	apply("setup", "setup_redeem")
	apply("machine", "machine_enroll")
	apply("machine", "machine_connect")
	apply("pat", "pat_access")
	refresh()
	s := gateways["pat"]
	op, err := s.challenge(ctx, newOperation(s.cfg.Grant, "pat_access"))
	must(t, err)
	p, err := op.sign(m.binding, s.cfg.Grant, m.sign, m.peer)
	must(t, err)
	loss := &droppedReply{exchange: s.remote}
	s.remote = loss
	_, err = s.use(ctx, p, secrets["pat"])
	assert(t, err != nil && loss.sent)
	result, err := s.status(ctx, op.ID)
	must(t, err)
	assert(t, result.Outcome == "unconfirmed" && result.Until == 0 && result.Online == nil)
	must(t, s.reconcile(ctx, result))
	var n int
	must(t, db.QueryRow(`SELECT count(*) FROM credential_v2.owner_history WHERE local_outcome='unconfirmed' AND disposition='approved' AND operation=$1`, op.ID).Scan(&n))
	assert(t, n == 1)
	_, err = s.challenge(ctx, newOperation(s.cfg.Grant, "pat_access"))
	assert(t, err != nil)
	t.Log("signed approval independently recovered after lost response, without local authorization or replay")
}

type droppedReply struct {
	exchange
	sent bool
}

func (x *droppedReply) PostEvidence(ctx context.Context, path string, wire []byte) ([]byte, transport.Evidence, error) {
	body, proof, err := x.exchange.PostEvidence(ctx, path, wire)
	if path == issuerPath && err == nil {
		x.sent = true
		return nil, transport.Evidence{}, context.DeadlineExceeded
	}
	return body, proof, err
}
