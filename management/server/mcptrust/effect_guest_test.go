// effect_guest_test.go|management/server/mcptrust/effect_guest_test.go|rev 4.2.0
//go:build linux

package mcptrust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	googleuuid "github.com/google/uuid"
)

var labelFixtureSQL = flag.String("mcp-label-guest-sql", "", "disposable Debian guest: absolute path to mcp-bridge label.sql")
var labelFixtureChild = flag.String("mcp-label-guest-child", "", "internal guest fixture: approved executor files")

// TestLabelExecutorGuest uses the production Apply path, enrolled unprivileged
// peer-authenticated PostgreSQL logins and two independent local ledgers. The
// profile signer, proposal issuer and effect witness are disposable test duties.
// They do not establish separate operator or hardware custody.
func TestLabelExecutorGuest(t *testing.T) {
	if *labelFixtureChild != "" {
		dir := filepath.Dir(*labelFixtureChild)
		raw, e := read(filepath.Join(dir, "executor"), 8192)
		var execConfig executor
		if e != nil {
			t.Fatal("fixture executor read")
		}
		if !strict(raw, &execConfig) {
			t.Fatal("fixture executor JSON")
		}
		v, e := openProfile(execConfig.Trust, execConfig.Catalog, true)
		if e != nil {
			t.Fatal("fixture profile enrollment")
		}
		change, e := read(*labelFixtureChild, 16384)
		claim, x := read(*labelFixtureChild+".claim", 8192)
		if e != nil || x != nil {
			t.Fatal("fixture claim files")
		}
		if _, _, e := v.decide(change, claim, execConfig.Target); e != nil {
			t.Fatal("fixture signed claim verification")
		}
		if err := Apply(filepath.Join(dir, "executor"), *labelFixtureChild, *labelFixtureChild+".claim", *labelFixtureChild+".receipt"); err != nil {
			t.Fatal(err)
		}
		return
	}
	if *labelFixtureSQL == "" {
		t.Skip("requires isolated PostgreSQL guest")
	}
	if os.Geteuid() != 0 || !filepath.IsAbs(*labelFixtureSQL) {
		t.Fatal("run as root only in a disposable guest")
	}
	const database = "mcp_review_fixture42"
	const base = "/var/lib/mcp-label-qualification42"
	roles := []string{"mcp42fixture_a", "mcp42fixture_b"}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	command := func(args ...string) string {
		t.Helper()
		raw, e := exec.Command(args[0], args[1:]...).CombinedOutput()
		if e != nil {
			t.Fatalf("guest setup failed (%s): %v %s", args[0], e, raw)
		}
		return strings.TrimSpace(string(raw))
	}
	psql := func(query string) string {
		return command("runuser", "-u", "postgres", "--", "psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", database, "-c", query)
	}
	// Fresh names only. Never replace an existing schema, role or home.
	must(os.Mkdir(base, 0755))
	defer os.RemoveAll(base)
	// Explicit mode permits traversal by the two isolated executors even
	// when the test launcher has a private umask. The arm directories stay 0700.
	must(os.Chmod(base, 0755))
	command("runuser", "-u", "postgres", "--", "createdb", database)
	defer command("runuser", "-u", "postgres", "--", "dropdb", database)
	for _, role := range roles {
		command("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", role)
		defer command("userdel", role)
		// The roles are dropped after the enclosing database is removed below.
		psql("CREATE ROLE " + role + " LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOINHERIT; GRANT CONNECT ON DATABASE " + database + " TO " + role)
	}
	// DB-level privileges survive DROP ROLE unless revoked. Explicitly revoke
	// local grants on the disposable database before deleting its two logins.
	defer func() {
		for _, role := range roles {
			psql("DROP OWNED BY " + role + "; DROP ROLE " + role)
		}
	}()
	command("runuser", "-u", "postgres", "--", "psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", database, "-f", *labelFixtureSQL)
	rootPub, rootKey, e := ed25519.GenerateKey(nil)
	must(e)
	defer clear(rootKey)
	onlinePub, onlineKey, e := ed25519.GenerateKey(nil)
	must(e)
	defer clear(onlineKey)
	effectPub, effectKey, e := ed25519.GenerateKey(nil)
	must(e)
	defer clear(effectKey)
	now := time.Now().Unix()
	p := profile{V: 1, Aud: audience, Catalog: sum([]byte("label-review-catalog")), Client: "fixture", Deployment: googleuuid.NewString(), Epoch: 1, Exp: now + 600, Iat: now - 5, Issuer: "https://issuer.example", Key: hex.EncodeToString(onlinePub), Leaf: sum([]byte("fixture leaf")), Mode: 4, Origin: "https://manager.example:8443", Path: "/api/mcp", Policy: 1, Previous: strings.Repeat("0", 64), Stream: googleuuid.NewString(), Tenant: "fixture", Tools: []string{"list_peers"}}
	wire := signTest(rootKey, "profile", p)
	digest := sum(wire)
	c := config{Version: 1, Issuer: p.Issuer, Tenant: p.Tenant, Subject: googleuuid.NewString(), Deployment: p.Deployment, Epoch: p.Epoch, Origin: p.Origin, Client: p.Client, AccountID: "fixture", UserID: "fixture", RootKey: hex.EncodeToString(rootPub), ProfileSHA256: digest, Mode: 4, Tools: p.Tools}
	target := "lab-review-label"
	psql(fmt.Sprintf("INSERT INTO mcp_review.labels VALUES('%s','%s','initial',1)", digest, target))
	dirs := []string{filepath.Join(base, "a"), filepath.Join(base, "b")}
	for i, dir := range dirs {
		role := roles[i]
		u, e := user.Lookup(role)
		must(e)
		uid, e := strconv.Atoi(u.Uid)
		must(e)
		gid, e := strconv.Atoi(u.Gid)
		must(e)
		must(os.Mkdir(dir, 0700))
		must(os.Chown(dir, uid, gid))
		curr := c
		curr.ProfileFile = dir + "/profile"
		curr.StateFile = dir + "/state"
		curr.LedgerDir = dir + "/ledger"
		must(os.Mkdir(curr.LedgerDir, 0700))
		must(os.Chown(curr.LedgerDir, uid, gid))
		write := func(path string, raw []byte) { put(t, path, raw); must(os.Chown(path, uid, gid)) }
		write(curr.ProfileFile, wire)
		write(curr.LedgerDir+"/floor", []byte(digest))
		cfg, e := json.Marshal(curr)
		must(e)
		write(dir+"/config", cfg)
		eCfg, e := json.Marshal(executor{Trust: dir + "/config", Catalog: p.Catalog, Target: target, Seed: dir + "/seed", Socket: "/run/postgresql", Database: database})
		must(e)
		write(dir+"/executor", eCfg)
		write(dir+"/seed", effectKey.Seed())
		psql(fmt.Sprintf("INSERT INTO mcp_review.enrollment VALUES('%s'::regrole,'%s','%s'); GRANT USAGE ON SCHEMA mcp_review TO %s; GRANT EXECUTE ON FUNCTION mcp_review.lookup(text,text,uuid,text,text), mcp_review.apply(text,text,uuid,text,text,text,text,bigint,bigint,text) TO %s", role, digest, target, role, role))
	}
	writeRole := func(i int, path string, raw []byte) {
		t.Helper()
		u, e := user.Lookup(roles[i])
		must(e)
		uid, e := strconv.Atoi(u.Uid)
		must(e)
		gid, e := strconv.Atoi(u.Gid)
		must(e)
		put(t, path, raw)
		must(os.Chown(path, uid, gid))
	}
	type change struct {
		body, claim []byte
		request     string
	}
	proposalFor := func(before, after string, rev int64, lifetime time.Duration) change {
		stamp := time.Now()
		v := proposal{After: value{after}, Arguments: value{after}, Before: value{before}, BeforeVersion: rev, Effect: "replace_review_label", ExpiresMS: stamp.Add(lifetime).UnixMilli(), Operation: googleuuid.NewString(), Profile: digest, Proposer: c.Subject, Risk: "isolated_fixture", Schema: sum([]byte("netbranch/mcp/set_review_label")), Target: target, Tool: "set_review_label", V: 1}
		body, e := json.Marshal(v)
		must(e)
		claim := signTest(onlineKey, "claim", ticket{Digest: sum(append([]byte("netbranch/mcp/change\x00"), body...)), Exp: stamp.Unix() + 45, Iat: stamp.Unix(), Operation: v.Operation, Profile: digest, V: 1})
		return change{body, claim, sum(claim)}
	}
	var sequence int64
	var revoked []string
	publishState := func(active []string) {
		sequence++
		slices.Sort(active)
		slices.Sort(revoked)
		stamp := time.Now().Unix()
		if active == nil {
			active = []string{}
		}
		if revoked == nil {
			revoked = []string{}
		}
		b := signTest(onlineKey, "state", snapshot{Active: active, Epoch: 1, Exp: stamp + 14, Iat: stamp, Profile: digest, Revoked: revoked, Seq: sequence, Stream: p.Stream, V: 1})
		for i, dir := range dirs {
			writeRole(i, dir+"/state", b)
		}
	}
	exe, e := os.Executable()
	must(e)
	launch := func(i int, name string, v change) (*exec.Cmd, string) {
		path := filepath.Join(dirs[i], name)
		writeRole(i, path, v.body)
		writeRole(i, path+".claim", v.claim)
		cmd := exec.Command("runuser", "-u", roles[i], "--", exe, "-test.run=^TestLabelExecutorGuest$", "-mcp-label-guest-child="+path)
		return cmd, path + ".receipt"
	}
	readLabel := func(want string) {
		t.Helper()
		got := psql("SELECT label||':'||revision FROM mcp_review.labels")
		if got != want {
			t.Fatalf("unexpected label %s != %s", got, want)
		}
	}
	count := func(want string) {
		t.Helper()
		if n := psql("SELECT count(*) FROM mcp_review.receipts"); n != want {
			t.Fatalf("unexpected receipt count %s", n)
		}
	}
	candidates := []change{proposalFor("initial", "first", 1, time.Minute), proposalFor("initial", "second", 1, time.Minute)}
	publishState([]string{candidates[0].request, candidates[1].request})
	first, pathA := launch(0, "claim-a", candidates[0])
	second, pathB := launch(1, "claim-b", candidates[1])
	var outputA, outputB bytes.Buffer
	first.Stdout, first.Stderr = &outputA, &outputA
	second.Stdout, second.Stderr = &outputB, &outputB
	must(first.Start())
	must(second.Start())
	errors := []error{first.Wait(), second.Wait()}
	if (errors[0] == nil) == (errors[1] == nil) {
		t.Fatalf("exactly one claimant must commit: %v\n%s\n%s", errors, &outputA, &outputB)
	}
	winner, label, path := 0, "first", pathA
	if errors[1] == nil {
		winner, label, path = 1, "second", pathB
	}
	readLabel(label + ":2")
	count("1")
	receipt, e := os.ReadFile(path)
	must(e)
	var observed result
	if !check(receipt, "receipt", hex.EncodeToString(effectPub), &observed) || observed.Version != 2 {
		t.Fatal("signed effect receipt")
	}
	// The lost output is resolved with the exact claim under the isolated
	// enrolled role. A withdrawal cannot authorize a new effect.
	revoked = []string{candidates[0].request, candidates[1].request}
	publishState(nil)
	other := 1 - winner
	retry, recovered := launch(other, "recovered", candidates[winner])
	if raw, e := retry.CombinedOutput(); e != nil {
		t.Fatalf("historical receipt readback: %v %s", e, raw)
	}
	got, e := os.ReadFile(recovered)
	must(e)
	if !bytes.Equal(receipt, got) {
		t.Fatal("historical receipt changed")
	}
	count("1")
	denied := proposalFor(label, "initial", 2, time.Minute)
	revoked = append(revoked, denied.request)
	publishState(nil)
	bad, _ := launch(0, "withdrawn", denied)
	if bad.Run() == nil {
		t.Fatal("withdrawn new claim committed")
	}
	readLabel(label + ":2")
	inverse := proposalFor(label, "initial", 2, time.Minute)
	publishState([]string{inverse.request})
	cmd, receipt2 := launch(1, "inverse", inverse)
	if raw, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("independent inverse: %v %s", e, raw)
	}
	readLabel("initial:3")
	count("2")
	raw, e := os.ReadFile(receipt2)
	must(e)
	if !check(raw, "receipt", hex.EncodeToString(effectPub), &observed) || observed.Version != 3 {
		t.Fatal("inverse receipt")
	}
	// Hold the application row through its approved deadline. The SQL
	// function rechecks time after the row lock and must roll back the write.
	pending := proposalFor("initial", "late", 3, 3*time.Second)
	publishState([]string{pending.request})
	blocker := exec.Command("runuser", "-u", "postgres", "--", "psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", database, "-c", "BEGIN; SELECT * FROM mcp_review.labels FOR UPDATE; SELECT pg_sleep(5); COMMIT;")
	must(blocker.Start())
	deadline := time.Now().Add(time.Second)
	for psql("SELECT count(*) FROM pg_stat_activity WHERE datname='"+database+"' AND wait_event='PgSleep'") == "0" {
		if time.Now().After(deadline) {
			_ = blocker.Process.Kill()
			_ = blocker.Wait()
			t.Fatal("row lock not held")
		}
		time.Sleep(20 * time.Millisecond)
	}
	bad, _ = launch(0, "late", pending)
	if bad.Run() == nil {
		t.Fatal("expired effect committed")
	}
	must(blocker.Wait())
	readLabel("initial:3")
	count("2")
	for _, role := range roles {
		bad := exec.Command("runuser", "-u", role, "--", "psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", database, "-c", "UPDATE mcp_review.labels SET label='bypass'")
		if bad.Run() == nil {
			t.Fatal("executor role acquired direct table update")
		}
	}
	t.Log("two independent local claimants: one effect, exact historical cross-arm receipt, independently issued inverse, withdrawn and lock-delayed effects refused, direct table writes denied")
}
