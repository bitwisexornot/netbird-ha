// live_test.go|management/server/workload/live_test.go|rev 2.0.0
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

	"github.com/netbirdio/netbird/management/server/issuerstate/transport"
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
		Duties map[string]struct {
			Transport transport.Config
			Seed      string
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
	db := databaseFixture(t, m, profile)
	_, e = db.Exec("UPDATE issuer_scope SET cursor=$1, head_cursor=$1, acknowledged=$1,digest=$2,head_digest=$2", rollout.Cursor, rollout.Digest)
	must(t, e)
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
		t.Log("requesting", action)
		s := gateways[f]
		op, e := s.challenge(ctx, newOperation(s.cfg.Grant, action))
		must(t, e)
		proof, e := op.sign(m.binding, s.cfg.Grant, m.sign, m.peer)
		must(t, e)
		result, e := s.use(ctx, proof, secrets[f])
		must(t, e)
		assert(t, result.Outcome == "committed" && result.Until > time.Now().UnixMilli())
		if f == "pat" {
			assert(t, result.Online != nil && *result.Online)
		}
		_, e = s.use(ctx, proof, secrets[f])
		assert(t, e != nil)
		t.Log("committed and replay rejected", action)
	}
	apply("setup", "setup_redeem")
	apply("machine", "machine_enroll")
	apply("machine", "machine_connect")
	apply("pat", "pat_access")
}
