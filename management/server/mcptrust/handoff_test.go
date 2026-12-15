// handoff_test.go|management/server/mcptrust/handoff_test.go|rev 3.0.0
//go:build linux

package mcptrust

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestFencedHandoff(t *testing.T) {
	f := fixtureFor(t)
	now := time.Now().Unix()
	review, rk, _ := ed25519.GenerateKey(nil)
	witness, wk, _ := ed25519.GenerateKey(nil)
	nextKey, nk, _ := ed25519.GenerateKey(nil)
	p := f.p
	p.Previous = f.c.ProfileSHA256
	p.Key = hex.EncodeToString(nextKey)
	p.Stream = "55555555-5555-4555-8555-555555555555"
	p.Epoch++
	cfg := f.c
	cfg.Epoch = p.Epoch
	cfg.ProfileFile = f.dir + "/next-profile"
	profileBytes := signTest(f.root, "profile", p)
	cfg.ProfileSHA256 = sum(profileBytes)
	put(t, cfg.ProfileFile, profileBytes)
	storeJSON := func(name string, x any) {
		t.Helper()
		raw, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		put(t, f.dir+"/"+name, raw)
	}
	storeJSON("next", cfg)
	pins := handoffPins{Catalog: p.Catalog, Before: f.dir + "/config", After: f.dir + "/next", Reviewer: hex.EncodeToString(review), Witness: hex.EncodeToString(witness)}
	storeJSON("pins", pins)
	final := f.snap
	final.Seq = 22
	final.Revoked = final.Active
	final.Active = []string{}
	raw := signTest(f.key, "state", final)
	floor := cfg.LedgerDir + "/floor"
	put(t, floor, raw)
	first := snapshot{V: 1, Active: []string{}, Revoked: []string{}, Seq: 1, Stream: p.Stream, Profile: cfg.ProfileSHA256, Epoch: p.Epoch, Iat: now, Exp: now + 15}
	firstBytes := signTest(nk, "state", first)
	d := handoffDecision{V: 1, Operation: sid, Account: cfg.AccountID, Subject: cfg.Subject, User: cfg.UserID,
		Exp: now + 600, Iat: now, Previous: p.Previous, Successor: cfg.ProfileSHA256, First: sum(firstBytes), Final: sum(raw)}
	bundle := handoffBundle{Review: string(signTest(rk, "handoff-review", d)), Witness: string(signTest(wk, "handoff-witness", d)), Final: string(raw), First: string(firstBytes)}
	execute := func(b handoffBundle, ok bool) {
		t.Helper()
		storeJSON("bundle", b)
		if (Handoff(f.dir+"/pins", f.dir+"/bundle") == nil) != ok {
			t.Fatal("unexpected handoff result")
		}
	}
	bad := bundle
	bad.Witness = bad.Review
	execute(bad, false)
	bad = bundle
	bad.First = string(raw)
	execute(bad, false)
	pinned := pins
	pinned.Witness = pinned.Reviewer
	storeJSON("pins", pinned)
	execute(bundle, false)
	storeJSON("pins", pins)
	put(t, floor, signTest(f.key, "state", f.snap))
	execute(bundle, false)
	put(t, floor, raw)
	put(t, cfg.LedgerDir+"/suspended", raw)
	execute(bundle, false)
	// Remove only the synthetic marker created in this isolated test.
	if err := os.Remove(cfg.LedgerDir + "/suspended"); err != nil {
		t.Fatal(err)
	}
	execute(bundle, true)
	archive := cfg.LedgerDir + "/retired-" + p.Previous
	saved, err := read(archive, 160000)
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce power loss after archiving and before the floor rename.
	put(t, floor, raw)
	execute(bundle, true)
	execute(bundle, true)
	if _, err = f.current(); err == nil {
		t.Fatal("retired reader accepted a prior state")
	}
	next, err := Open(f.dir+"/next", p.Catalog)
	if err != nil {
		t.Fatal(err)
	}
	first.Seq++
	put(t, cfg.StateFile, signTest(nk, "state", first))
	if _, err = next.current(); err != nil {
		t.Fatal(err)
	}
	execute(bundle, false)
	if after, e := read(archive, 160000); e != nil || string(saved) != string(after) {
		t.Fatal("lost retirement record")
	}
}
