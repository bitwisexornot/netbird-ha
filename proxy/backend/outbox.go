// outbox.go|proxy/backend/outbox.go|rev 4.0.0
package backend

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
)

// OutboxSchema adds immutable application-owned delivery records after Schema.
//
//go:embed outbox.sql
var OutboxSchema string

// RecipientSchema belongs to the downstream service's independent database.
//
//go:embed recipient.sql
var RecipientSchema string

// Outbox commits a bounded service command in the journal's business transaction.
// Destination and Verifier come from a protected owner enrollment, never a request.
type Outbox struct {
	Journal     Journal
	Destination string
	Verifier    ed25519.PublicKey
}

// Delivery is signed by the application after a durable one-time dispatch.
// It contains no portal or proxy authentication fields.
type Delivery struct {
	Deployment  string `json:"deployment"`
	Resource    string `json:"resource"`
	Destination string `json:"destination"`
	Operation   string `json:"operation"`
	Intent      string `json:"intent"`
	ExpiresMS   int64  `json:"expiresMS"`
	Command     []byte `json:"command"`
	Signature   []byte `json:"signature"`
}

// Confirmation is signed only by the recipient. A 202 at the gateway proves
// durable queue admission, never final application at another service.
type Confirmation struct {
	Disposition string `json:"disposition"`
	Signature   []byte `json:"signature"`
}

// Record is the owner-only historical view. A reserved dispatch without a
// confirmation remains unresolved even after the original deadline.
type Record struct {
	Commitment   string
	Claimed      bool
	Confirmation *Confirmation
}

// Recipient executes a delivery under independent local authorization. Its
// transport must independently enforce the enrolled sender's mTLS identity.
type Recipient struct {
	DB                                *sql.DB
	Deployment, Resource, Destination string
	SenderLeaf                        string
	Sender                            ed25519.PublicKey
	Key                               ed25519.PrivateKey
}

// Commitment binds the recipient and bounded command to this one operation.
func (d Delivery) Commitment() string {
	return deployment.SHA([]byte("netbranch/application-command/1\n" + d.Deployment + "\n" +
		d.Resource + "\n" + d.Destination + "\n" + d.Operation + "\n" + d.Intent + "\n" +
		strconv.FormatInt(d.ExpiresMS, 10) + "\n" + deployment.SHA(d.Command) + "\n"))
}

func (d Delivery) transcript() []byte {
	return []byte("netbranch/application-dispatch/1\n" + d.Commitment() + "\n")
}

func (c Confirmation) transcript(commitment string) []byte {
	return []byte("netbranch/application-confirmation/1\n" + commitment + "\n" + c.Disposition + "\n")
}

func (c Confirmation) verify(public ed25519.PublicKey, commitment string) bool {
	return len(public) == ed25519.PublicKeySize && deployment.ValidHash(commitment) &&
		(c.Disposition == "applied" || c.Disposition == "refused") &&
		ed25519.Verify(public, c.transcript(commitment), c.Signature)
}

func enrolled(site, resource, dest string, signing ed25519.PrivateKey, other ed25519.PublicKey) bool {
	return deployment.ID(site) && deployment.ID(resource) && deployment.ID(dest) &&
		resource != dest && len(signing) == ed25519.PrivateKeySize && len(other) == ed25519.PublicKeySize &&
		deployment.ValidHash(hex.EncodeToString(other)) && !signing.Public().(ed25519.PublicKey).Equal(other)
}

func (o Outbox) valid() bool {
	j := o.Journal
	return j.DB != nil && deployment.ValidHash(j.GatewaySHA256) &&
		enrolled(j.Deployment, j.Resource, o.Destination, j.Key, o.Verifier)
}

// Enqueue is used only after independent application authentication. The caller
// locks and validates the exact command in authorize. Only 202 queues it. A 4xx
// produces a signed refusal and rolls back any application changes.
func (o Outbox) Enqueue(r *http.Request, command []byte, authorize func(context.Context, *sql.Tx, []byte) (int, error)) (Outcome, error) {
	if !o.valid() || authorize == nil || len(command) == 0 || len(command) > 32768 {
		return Outcome{}, ErrUnavailable
	}
	j := o.Journal
	expires, err := strconv.ParseInt(one(r, "X-NetBranch-Expires-Ms"), 10, 64)
	if err != nil {
		return Outcome{}, ErrUnavailable
	}
	d := Delivery{Deployment: j.Deployment, Resource: j.Resource, Destination: o.Destination,
		Operation: one(r, "X-NetBranch-Backend-Operation"), Intent: one(r, "X-NetBranch-Intent"),
		ExpiresMS: expires, Command: append([]byte(nil), command...)}
	return j.Apply(r, func(ctx context.Context, tx *sql.Tx) (int, error) {
		commitment := d.Commitment()
		status, e := authorize(ctx, tx, d.Command)
		if e != nil || status >= 400 && status <= 499 {
			return status, e
		}
		if status != http.StatusAccepted || commitment != d.Commitment() {
			return 0, ErrUnavailable
		}
		_, e = tx.ExecContext(ctx, `INSERT INTO nb_application.outbox
            (operation,destination,verifier,command,expires_ms,commitment)
            VALUES ($1,$2,$3,$4,$5,$6)`, d.Operation, d.Destination, hex.EncodeToString(o.Verifier), d.Command, d.ExpiresMS, commitment)
		return status, e
	})
}

const scoped = ` FROM nb_application.outbox q JOIN nb_application.outcomes j USING(operation)
    WHERE q.operation=$1 AND q.destination=$2 AND q.verifier=$3 AND j.deployment=$4 AND j.resource=$5
    AND j.caller=$6 AND j.intent=$7 AND NOT pg_is_in_recovery() AND current_setting('fsync')='on'
    AND current_setting('synchronous_commit') IN ('on','remote_apply')`

func (o Outbox) scope(operation, intent string) []any {
	j := o.Journal
	return []any{operation, o.Destination, hex.EncodeToString(o.Verifier), j.Deployment, j.Resource, j.GatewaySHA256, intent}
}

// History recovers the digest needed for independent downstream lookup after
// a crash. The caller must authorize this read under the current owner policy.
func (o Outbox) History(ctx context.Context, operation, intent string) (Record, error) {
	if !o.valid() || !deployment.ID(operation) || !deployment.ValidHash(intent) {
		return Record{}, ErrUnavailable
	}
	var r Record
	var c Confirmation
	var receipt string
	err := o.Journal.DB.QueryRowContext(ctx, `SELECT q.commitment,j.receipt,
        EXISTS(SELECT FROM nb_application.dispatches d WHERE d.operation=q.operation),
        COALESCE((SELECT disposition FROM nb_application.confirmations WHERE operation=q.operation),''),
        (SELECT signature FROM nb_application.confirmations WHERE operation=q.operation)`+scoped,
		o.scope(operation, intent)...).Scan(&r.Commitment, &receipt, &r.Claimed, &c.Disposition, &c.Signature)
	policy := resourcegate.Policy{ReceiptKey: hex.EncodeToString(o.Journal.Key.Public().(ed25519.PublicKey))}
	outcome, e := policy.VerifyReceipt(operation, intent, receipt)
	if err != nil || e != nil || outcome.Status != http.StatusAccepted || !deployment.ValidHash(r.Commitment) {
		return Record{}, ErrUnavailable
	}
	if c.Disposition != "" || len(c.Signature) != 0 {
		if !r.Claimed || !c.verify(o.Verifier, r.Commitment) {
			return Record{}, ErrUnavailable
		}
		r.Confirmation = &c
	}
	return r, nil
}

// Claim reserves once under the original deadline. A missing or late result
// is unresolved. Never retry the effect based on an absent confirmation.
func (o Outbox) Claim(ctx context.Context, operation, intent string) (Delivery, error) {
	if !o.valid() || !deployment.ID(operation) || !deployment.ValidHash(intent) {
		return Delivery{}, ErrUnavailable
	}
	j := o.Journal
	d := Delivery{Deployment: j.Deployment, Resource: j.Resource, Destination: o.Destination, Operation: operation, Intent: intent}
	var commitment, receipt string
	// The immutable dispatch row commits before any signed command is released.
	err := j.DB.QueryRowContext(ctx, `WITH pending AS (SELECT q.*,j.receipt`+scoped+
		` AND clock_timestamp()<to_timestamp(q.expires_ms::double precision/1000)),
        taken AS (INSERT INTO nb_application.dispatches(operation) SELECT operation FROM pending
        ON CONFLICT DO NOTHING RETURNING operation)
        SELECT command,expires_ms,commitment,receipt FROM pending JOIN taken USING(operation)`,
		o.scope(operation, intent)...).Scan(&d.Command, &d.ExpiresMS, &commitment, &receipt)
	policy := resourcegate.Policy{ReceiptKey: hex.EncodeToString(j.Key.Public().(ed25519.PublicKey))}
	record, e := policy.VerifyReceipt(operation, intent, receipt)
	if err != nil || e != nil || record.Status != http.StatusAccepted || d.Commitment() != commitment ||
		ctx.Err() != nil || time.Now().UnixMilli() >= d.ExpiresMS {
		return Delivery{}, ErrUnavailable
	}
	d.Signature = ed25519.Sign(j.Key, d.transcript())
	return d, nil
}

// Confirm retains an authenticated recipient answer, including a refusal.
// A lost response can be recovered by repeating this exact confirmation.
func (o Outbox) Confirm(ctx context.Context, operation, intent, commitment string, c Confirmation) error {
	if !o.valid() || !deployment.ID(operation) || !deployment.ValidHash(intent) ||
		!c.verify(o.Verifier, commitment) {
		return ErrUnavailable
	}
	args := append(o.scope(operation, intent), commitment, c.Disposition, c.Signature)
	_, err := o.Journal.DB.ExecContext(ctx, `INSERT INTO nb_application.confirmations(operation,disposition,signature)
        SELECT q.operation,$9,$10`+scoped+` AND q.commitment=$8 ON CONFLICT DO NOTHING`, args...)
	if err != nil {
		return ErrUnavailable
	}
	result, err := o.History(ctx, operation, intent)
	if err != nil || result.Commitment != commitment || result.Confirmation == nil ||
		result.Confirmation.Disposition != c.Disposition || !bytes.Equal(result.Confirmation.Signature, c.Signature) {
		return ErrUnavailable
	}
	return nil
}

func (s Recipient) valid() bool {
	return s.DB != nil && deployment.ValidHash(s.SenderLeaf) && enrolled(s.Deployment, s.Resource, s.Destination, s.Key, s.Sender)
}

// Apply runs only after transport authentication. The recipient must verify
// live authority inside effect and perform business writes using only tx.
// Returning false rolls back all these writes and commits a signed refusal.
func (s Recipient) Apply(ctx context.Context, d Delivery, effect func(context.Context, *sql.Tx, []byte) (bool, error)) (Confirmation, error) {
	now := time.Now().UnixMilli()
	if !s.valid() || effect == nil || d.Deployment != s.Deployment || d.Resource != s.Resource || d.Destination != s.Destination ||
		!deployment.ID(d.Operation) || !deployment.ValidHash(d.Intent) || len(d.Command) < 1 || len(d.Command) > 32768 ||
		d.ExpiresMS <= now || d.ExpiresMS > now+5000 || !ed25519.Verify(s.Sender, d.transcript(), d.Signature) {
		return Confirmation{}, ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(d.ExpiresMS))
	defer cancel()
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Confirmation{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	// Contending deliveries must reconcile the original attempt. Do not
	// spend their signed delivery lifetime waiting to execute the same effect.
	var locked bool
	if err = tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, "nb-recipient:"+d.Operation).Scan(&locked); err != nil || !locked {
		return Confirmation{}, ErrUnavailable
	}
	var ready bool
	err = tx.QueryRowContext(ctx, `SELECT NOT pg_is_in_recovery() AND current_setting('fsync')='on'
        AND current_setting('synchronous_commit') IN ('on','remote_apply')
        AND NOT EXISTS(SELECT FROM nb_recipient.deliveries WHERE operation=$1)
        AND clock_timestamp()<to_timestamp($2::double precision/1000)`, d.Operation, d.ExpiresMS).Scan(&ready)
	if err != nil || !ready {
		return Confirmation{}, ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, "SAVEPOINT business"); err != nil {
		return Confirmation{}, ErrUnavailable
	}
	commitment := d.Commitment()
	accepted, err := effect(ctx, tx, d.Command)
	if err != nil || ctx.Err() != nil || d.Commitment() != commitment {
		return Confirmation{}, ErrUnavailable
	}
	c := Confirmation{Disposition: "applied"}
	if !accepted {
		if _, err = tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT business"); err != nil {
			return Confirmation{}, ErrUnavailable
		}
		c.Disposition = "refused"
	}
	c.Signature = ed25519.Sign(s.Key, c.transcript(commitment))
	res, err := tx.ExecContext(ctx, `INSERT INTO nb_recipient.deliveries(operation,destination,commitment,disposition,signature,sender_leaf,sender_key)
        SELECT $1,$2,$3,$4,$5,$7,$8 WHERE clock_timestamp()<to_timestamp($6::double precision/1000)`,
		d.Operation, d.Destination, commitment, c.Disposition, c.Signature, d.ExpiresMS, s.SenderLeaf, deployment.SHA(s.Sender))
	if err != nil {
		return Confirmation{}, ErrUnavailable
	}
	if n, e := res.RowsAffected(); e != nil || n != 1 || ctx.Err() != nil || tx.Commit() != nil {
		return Confirmation{}, ErrUnavailable
	}
	return c, nil
}

// Lookup requires fresh read authorization and the original sender's verified
// channel. Never invoke Apply to resolve an uncertain outcome.
func (s Recipient) Lookup(ctx context.Context, operation, commitment string) (Confirmation, error) {
	var result Confirmation
	if !s.valid() || !deployment.ID(operation) || !deployment.ValidHash(commitment) {
		return Confirmation{}, ErrUnavailable
	}
	err := s.DB.QueryRowContext(ctx, `SELECT disposition,signature FROM nb_recipient.deliveries
        WHERE operation=$1 AND destination=$2 AND commitment=$3 AND sender_leaf=$4 AND sender_key=$5
        AND NOT pg_is_in_recovery()`,
		operation, s.Destination, commitment, s.SenderLeaf, deployment.SHA(s.Sender)).Scan(&result.Disposition, &result.Signature)
	if err != nil || !result.verify(s.Key.Public().(ed25519.PublicKey), commitment) {
		return Confirmation{}, ErrUnavailable
	}
	return result, nil
}
