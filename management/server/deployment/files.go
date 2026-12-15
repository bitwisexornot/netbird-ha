// files.go|management/server/deployment/files.go|rev 2.1.0

package deployment

import (
	"context"
	"time"
)

type PacketHash func(context.Context, string) (string, error)

func ReadTrust(path string) (Trust, string, error) {
	var t Trust
	b, e := Read(path)
	if e != nil || Decode(b, &t) != nil || !t.Valid() {
		return Trust{}, "", ErrInvalid
	}
	return t, SHA(b), nil
}

// VerifyFiles deliberately keeps source report bytes and the public key
// inventory outside the database. A copied approval alone has no authority.
func VerifyFiles(ctx context.Context, trust Trust, scope Scope, path string, report []byte, hash PacketHash) (string, error) {
	if scope.Original != nil {
		*scope.Original = Archived{}
	}
	var a Approvals
	inputs, e := Read(path)
	if e != nil {
		return "", ErrInvalid
	}
	if Decode(inputs, &a) != nil {
		// A successor can be consumed only by a later operation that
		// compares the original evidence and commits the successor separately.
		// Never write successor evidence under an initial conversion UUID.
		if scope.Original == nil || !ValidHash(scope.Inventory) {
			return "", ErrInvalid
		}
		return verifyRenewals(ctx, trust, scope, inputs, report, hash, time.Now())
	}
	if !trust.Valid() {
		return "", ErrInvalid
	}
	raw, e := Read(a.PlanFile)
	if e != nil {
		return "", e
	}
	receipt, e := Read(a.ReceiptFile)
	if e != nil {
		return "", e
	}
	packet, e := hash(ctx, string(raw))
	if e != nil {
		return "", ErrInvalid
	}
	if VerifyReview(trust, scope, a, report, raw, receipt, packet, time.Now()) != nil {
		return "", ErrInvalid
	}
	if scope.Original != nil {
		var rb Readback
		if Decode(receipt, &rb) != nil {
			return "", ErrInvalid
		}
		*scope.Original = Archived{CurrentBackup: scope.Backup, Expires: rb.Expires}
	}
	return SHA(receipt), nil
}

const PacketSQL = `SELECT encode(sha256(convert_to($1::jsonb::text,'UTF8')),'hex')`
