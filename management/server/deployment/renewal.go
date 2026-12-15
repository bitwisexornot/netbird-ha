// renewal.go|management/server/deployment/renewal.go|rev 2.1.0
package deployment

import (
	"context"
	"encoding/json"
	"reflect"
	"time"
)

// Archived identifies the original approval and the verified current horizon.
type Archived struct {
	Plan, Receipt, Packet string
	// Set only after validating every signature and the complete chain.
	CurrentBackup string
	Expires       int64
}

// RenewalBundle lists independent protected approval files, oldest first.
// Every link is checked under the locally installed trust. No link can
// change the original migration or authenticate its own signing keys.
type RenewalBundle struct {
	Version       int      `json:"version"`
	Files         []string `json:"files"`
	CurrentBackup string   `json:"currentBackupSHA256"`
}
type renewalPlan struct {
	Plan
	Original           string `json:"original_operation_id"`
	OriginalPacket     string `json:"original_packet_sha256"`
	PredecessorReceipt string `json:"predecessor_sha256"`
	Inventory          string `json:"inventory_sha256"`
}

func RenewalInventory(s Scope, backup string) string {
	state := s.Inventory
	if state == "" {
		state = s.Source
	}
	return SHA([]byte("netbird-ha/review-inventory/v2\x00" + s.Operation + "\x00" + state + "\x00" + s.Target + "\x00" + s.Mapping + "\x00" + s.Permissions + "\x00" + backup))
}

func verifyRenewals(ctx context.Context, t Trust, s Scope, inputs, report []byte, hash PacketHash, now time.Time) (string, error) {
	var bundle RenewalBundle
	if Decode(inputs, &bundle) != nil || bundle.Version != 2 || !ValidHash(bundle.CurrentBackup) || len(bundle.Files) < 2 || len(bundle.Files) > 16 {
		return "", ErrInvalid
	}
	seen := map[string]bool{}
	var original Plan
	var archived Archived
	var priorExpiry int64
	var firstPacket, previous string
	for index, path := range bundle.Files {
		var a Approvals
		var rb Readback
		cfg, e := Read(path)
		if e != nil || Decode(cfg, &a) != nil {
			return "", ErrInvalid
		}
		raw, e := Read(a.PlanFile)
		if e != nil {
			return "", ErrInvalid
		}
		receipt, e := Read(a.ReceiptFile)
		if e != nil || Decode(receipt, &rb) != nil || rb.Expires <= 0 || seen[rb.Operation] || !ID(rb.Operation) {
			return "", ErrInvalid
		}
		seen[rb.Operation] = true
		endpoint := index == len(bundle.Files)-1
		at := now
		if !endpoint {
			if rb.Expires > now.Unix() {
				return "", ErrInvalid
			}
			at = time.UnixMilli(rb.Expires*1000 - 1)
		}
		packet, e := hash(ctx, string(raw))
		if e != nil || !ValidHash(packet) {
			return "", ErrInvalid
		}
		if index == 0 {
			if Decode(raw, &original) != nil || VerifyReview(t, s, a, report, raw, receipt, packet, at) != nil {
				return "", ErrInvalid
			}
			firstPacket = packet
			archived = Archived{Plan: SHA(raw), Receipt: SHA(receipt), Packet: packet}
		} else {
			var p renewalPlan
			var fields map[string]json.RawMessage
			if Decode(raw, &p) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 22 || p.Version != 2 ||
				p.Original != original.Operation || p.OriginalPacket != firstPacket || p.PredecessorReceipt != previous ||
				p.Expires <= at.Unix() || p.Expires-at.Unix() > 86400 || p.Expires <= priorExpiry || !ValidHash(p.Inventory) ||
				endpoint && p.Inventory != RenewalInventory(s, bundle.CurrentBackup) {
				return "", ErrInvalid
			}
			expected := original
			expected.Version, expected.Operation, expected.Expires = 2, rb.Operation, rb.Expires
			if !reflect.DeepEqual(p.Plan, expected) || verifyReadback(t, a, p.Plan, rb, report, raw, receipt, packet, at, "v2") != nil {
				return "", ErrInvalid
			}
			for _, r := range rb.Signoffs {
				if r.Time < priorExpiry*1000 {
					return "", ErrInvalid
				}
			}
		}
		if endpoint {
			if s.Original != nil {
				archived.CurrentBackup = bundle.CurrentBackup
				archived.Expires = rb.Expires
				*s.Original = archived
			}
			return SHA(receipt), nil
		}
		previous, e = hash(ctx, string(receipt))
		if e != nil || !ValidHash(previous) {
			return "", ErrInvalid
		}
		priorExpiry = rb.Expires
	}
	return "", ErrInvalid
}
