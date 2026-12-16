// handoff.go|management/server/mcptrust/handoff.go|rev 3.0.0
package mcptrust

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// The deployment owner provisions these pins independently of the signed bundle.
// One identical, externally witnessed terminal checkpoint must have converged
// on both receivers and both Management processes before they are stopped.
type handoffPins struct {
	Catalog  string `json:"catalog"`
	Reviewer string `json:"reviewer"`
	Witness  string `json:"witness"`
	Before   string `json:"before"`
	After    string `json:"after"`
}

type handoffDecision struct {
	Account   string `json:"account"`
	Exp       int64  `json:"exp"`
	Final     string `json:"final"`
	First     string `json:"first"`
	Iat       int64  `json:"iat"`
	Operation string `json:"operation"`
	Previous  string `json:"previous"`
	Subject   string `json:"subject"`
	Successor string `json:"successor"`
	User      string `json:"user"`
	V         int    `json:"v"`
}

type handoffBundle struct {
	Review  string `json:"review"`
	Witness string `json:"witness"`
	Final   string `json:"final"`
	First   string `json:"first"`
}

// Handoff runs offline under the ledger UID with ingress and grant issuance
// fenced. It never starts services, installs configuration or clears a stop.
func Handoff(pinsPath, bundlePath string) error {
	raw, err := read(pinsPath, 16384)
	var pins handoffPins
	if err != nil || !strict(raw, &pins) || !pin(pins.Reviewer) || !pin(pins.Witness) || pins.Reviewer == pins.Witness {
		return errDenied
	}
	old, err := Open(pins.Before, pins.Catalog)
	if err != nil {
		return errDenied
	}
	next, err := Open(pins.After, pins.Catalog)
	if err != nil {
		return errDenied
	}
	b, err := read(bundlePath, 160000)
	var bundle handoffBundle
	var vote, seal handoffDecision
	if err != nil || !strict(b, &bundle) ||
		!check([]byte(bundle.Review), "handoff-review", pins.Reviewer, &vote) ||
		!check([]byte(bundle.Witness), "handoff-witness", pins.Witness, &seal) || vote != seal {
		return errDenied
	}
	a, z := old.c, next.c
	if a.LedgerDir != z.LedgerDir || a.RootKey != z.RootKey || a.Epoch >= z.Epoch ||
		a.Deployment != z.Deployment || a.Tenant != z.Tenant || a.Issuer != z.Issuer || a.Subject != z.Subject ||
		a.AccountID != z.AccountID || a.UserID != z.UserID || a.Client != z.Client || a.Origin != z.Origin ||
		old.p.Stream == next.p.Stream || next.p.Previous != a.ProfileSHA256 || next.p.Policy < old.p.Policy ||
		vote.V != 1 || !uuid(vote.Operation) || vote.Account != a.AccountID || vote.User != a.UserID || vote.Subject != a.Subject ||
		vote.Previous != a.ProfileSHA256 || vote.Successor != z.ProfileSHA256 ||
		vote.Final != sum([]byte(bundle.Final)) || vote.First != sum([]byte(bundle.First)) {
		return errDenied
	}
	for _, key := range []string{a.RootKey, old.p.Key, next.p.Key} {
		if key == pins.Reviewer || key == pins.Witness {
			return errDenied
		}
	}
	final, ok := old.decode([]byte(bundle.Final))
	first, okNext := next.decode([]byte(bundle.First))
	// The first empty snapshot may already have expired. It establishes only
	// a lower bound. It never admits a request without a live signed update.
	if !ok || !okNext || len(final.Active) != 0 || len(first.Active) != 0 || len(first.Revoked) != 0 ||
		first.Seq != 1 || final.Iat > first.Iat || first.Iat > vote.Iat {
		return errDenied
	}
	done, err := lock(a.LedgerDir)
	if err != nil {
		return errDenied
	}
	defer done()
	now := time.Now().Unix()
	if !old.enabled() || !validTime(vote.Iat, vote.Exp, now, 900) || now >= old.p.Exp || now >= next.p.Exp {
		return errDenied
	}
	prior, err := read(filepath.Join(a.LedgerDir, "floor"), 65536)
	if err != nil || (string(prior) != bundle.Final && string(prior) != bundle.First) {
		return errDenied
	}
	archive := "retired-" + a.ProfileSHA256
	path := filepath.Join(a.LedgerDir, archive)
	record, err := json.Marshal(bundle)
	if err != nil || len(record) > 160000 || len(bundle.First) > 65536 || len(bundle.Final) > 65536 {
		return errDenied
	}
	_, err = os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) && string(prior) == bundle.Final {
		if err = replace(a.LedgerDir, archive, record); err != nil {
			return errDenied
		}
	}
	saved, err := read(path, 160000)
	if err != nil || !bytes.Equal(saved, record) {
		return errDenied
	}
	if string(prior) == bundle.First {
		return nil
	}
	if time.Now().Unix() >= vote.Exp {
		return errDenied
	}
	return replace(a.LedgerDir, "floor", []byte(bundle.First))
}
