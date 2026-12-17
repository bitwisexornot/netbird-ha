// journal.go|proxy/backend/journal.go|rev 4.2.0

// Package backend provides a receipt journal for an independently authorized
// HTTP application and an optional outbox for a second transactional service.
package backend

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
	"github.com/google/uuid"
)

// Schema is the application owner migration for a new dedicated schema.
//
//go:embed schema.sql
var Schema string

const StatusPath = "/.well-known/netbranch-outcome"

var ErrUnavailable = errors.New("application operation unresolved")

type Journal struct {
	DB                                  *sql.DB
	Deployment, Resource, GatewaySHA256 string
	Key                                 ed25519.PrivateKey
}

type Outcome struct {
	Status  int
	Receipt string
}

// A completed handshake does not confer authority past certificate expiry.
// Select a still-valid verified chain for this exact leaf and keep the
// transport credential independent of both application-signing identities.
func verifiedUntil(state *tls.ConnectionState, pin string, now time.Time, signers ...ed25519.PublicKey) time.Time {
	if state == nil || state.Version != tls.VersionTLS13 || state.DidResume || !state.HandshakeComplete ||
		len(state.PeerCertificates) == 0 || !deployment.ValidHash(pin) {
		return time.Time{}
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || leaf.IsCA || deployment.SHA(leaf.Raw) != pin || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return time.Time{}
	}
	if pub, ok := leaf.PublicKey.(ed25519.PublicKey); ok {
		for _, key := range signers {
			if pub.Equal(key) {
				return time.Time{}
			}
		}
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || chain[0] == nil || !chain[0].Equal(leaf) {
			continue
		}
		end := leaf.NotAfter
		for _, cert := range chain[1:] {
			if cert == nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				end = time.Time{}
				break
			}
			if cert.NotAfter.Before(end) {
				end = cert.NotAfter
			}
		}
		if !end.IsZero() {
			return end
		}
	}
	return time.Time{}
}

func (j Journal) gatewayUntil(r *http.Request) time.Time {
	if r == nil || r.URL == nil || j.DB == nil || !deployment.ID(j.Deployment) || !deployment.ID(j.Resource) ||
		len(j.Key) != ed25519.PrivateKeySize {
		return time.Time{}
	}
	return verifiedUntil(r.TLS, j.GatewaySHA256, time.Now(), j.Key.Public().(ed25519.PublicKey))
}

func one(r *http.Request, name string) string {
	if r == nil {
		return ""
	}
	v := r.Header.Values(name)
	if len(v) != 1 {
		return ""
	}
	return v[0]
}

// Apply must only be called by the exact application route after its own
// authentication. The callback runs at most once per committed operation.
// All business effects and privilege checks must use the supplied transaction.
// For a 4xx refusal any application writes are rolled back to a savepoint.
func (j Journal) Apply(r *http.Request, effect func(context.Context, *sql.Tx) (int, error)) (Outcome, error) {
	op := one(r, "X-NetBranch-Backend-Operation")
	id := one(r, "X-NetBranch-Operation-ID")
	digest := one(r, "X-NetBranch-Intent")
	raw := one(r, "X-NetBranch-Expires-Ms")
	cutoff, err := strconv.ParseInt(raw, 10, 64)
	now := time.Now().UnixMilli()
	end := j.gatewayUntil(r)
	if end.IsZero() || !deployment.ID(id) || op != resourcegate.BackendOperation(j.Deployment, j.Resource, id) ||
		!deployment.ValidHash(digest) || err != nil || strconv.FormatInt(cutoff, 10) != raw || cutoff <= now || cutoff > now+5000 ||
		effect == nil || r.URL.RawQuery != "" || r.URL.Path == StatusPath {
		return Outcome{}, ErrUnavailable
	}
	switch r.Method {
	case http.MethodPost, http.MethodPatch, http.MethodDelete, http.MethodPut:
	default:
		return Outcome{}, ErrUnavailable
	}
	cutoff = min(cutoff, end.UnixMilli())
	ctx, cancel := context.WithDeadline(r.Context(), time.UnixMilli(cutoff))
	defer cancel()
	// Read committed takes a fresh snapshot after acquiring the transaction
	// lock. The unique constraints reinforce the fence across reconnects.
	tx, err := j.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Outcome{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	// Contending deliveries must reconcile the original attempt. Do not
	// spend their signed delivery lifetime waiting to execute the same effect.
	var locked bool
	if err = tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, "nb-application:"+op).Scan(&locked); err != nil || !locked {
		return Outcome{}, ErrUnavailable
	}
	var ready bool
	if tx.QueryRowContext(ctx, `SELECT NOT pg_is_in_recovery() AND current_setting('fsync')='on'
      AND current_setting('transaction_read_only')='off' AND current_setting('synchronous_commit') IN ('on','remote_apply')
      AND NOT EXISTS(SELECT FROM nb_application.outcomes WHERE operation=$1)`, op).Scan(&ready) != nil || !ready {
		return Outcome{}, ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, "SAVEPOINT business"); err != nil {
		return Outcome{}, ErrUnavailable
	}
	status, err := effect(ctx, tx)
	if err != nil || ctx.Err() != nil {
		return Outcome{}, ErrUnavailable
	}
	result := "committed"
	switch {
	case status >= 200 && status < 300:
	case status >= 400 && status < 500:
		if _, err = tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT business"); err != nil {
			return Outcome{}, ErrUnavailable
		}
		result = "refused"
	default:
		return Outcome{}, ErrUnavailable
	}
	receiptID := uuid.NewString()
	prefix := receiptID + "." + result + "." + strconv.Itoa(status)
	msg := "netbranch/application-receipt/1\n" + op + "\n" + digest + "\n" + prefix + "\n"
	receipt := prefix + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(j.Key, []byte(msg)))
	res, err := tx.ExecContext(ctx, `INSERT INTO nb_application.outcomes(operation,deployment,resource,management_operation,intent,caller,receipt_id,receipt)
     SELECT $1,$2,$3,$4,$5,$6,$7,$8 WHERE clock_timestamp()<to_timestamp($9::double precision/1000)`, op, j.Deployment, j.Resource, id, digest, j.GatewaySHA256, receiptID, receipt, cutoff)
	if err != nil {
		return Outcome{}, ErrUnavailable
	}
	if n, e := res.RowsAffected(); e != nil || n != 1 || ctx.Err() != nil || j.gatewayUntil(r).IsZero() || tx.Commit() != nil {
		return Outcome{}, ErrUnavailable
	}
	// A late commit might be durable. Withhold the response and let the
	// enrolled caller reconcile the original operation on a current channel.
	if ctx.Err() != nil || time.Now().UnixMilli() >= cutoff || j.gatewayUntil(r).IsZero() {
		return Outcome{}, ErrUnavailable
	}
	return Outcome{Status: status, Receipt: receipt}, nil
}

// ServeStatus exposes a committed receipt only over the enrolled mTLS
// channel. The response never contains the original application payload.
func (j Journal) ServeStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	op := one(r, "X-NetBranch-Backend-Operation")
	digest := one(r, "X-NetBranch-Intent")
	end := j.gatewayUntil(r)
	if end.IsZero() || !deployment.ID(op) || !deployment.ValidHash(digest) ||
		r.Method != "GET" || r.RequestURI != StatusPath || r.ContentLength != 0 ||
		len(r.TransferEncoding) > 0 || len(r.Trailer) > 0 || len(r.Header.Values("Authorization")) != 0 ||
		len(r.Header.Values("X-Application-Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if budget := time.Now().Add(2 * time.Second); budget.Before(end) {
		end = budget
	}
	ctx, cancel := context.WithDeadline(r.Context(), end)
	defer cancel()
	var receipt string
	err := j.DB.QueryRowContext(ctx, `SELECT receipt FROM nb_application.outcomes WHERE
        operation=$1 AND deployment=$2 AND resource=$3 AND intent=$4 AND caller=$5 AND NOT pg_is_in_recovery()`, op, j.Deployment, j.Resource, digest, j.GatewaySHA256).Scan(&receipt)
	p := resourcegate.Policy{ReceiptKey: hex.EncodeToString(j.Key.Public().(ed25519.PublicKey))}
	if _, e := p.VerifyReceipt(op, digest, receipt); err != nil || e != nil || ctx.Err() != nil ||
		!time.Now().Before(end) || j.gatewayUntil(r).IsZero() {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	controller := http.NewResponseController(w)
	if controller.SetWriteDeadline(end) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Connection", "close")
	w.Header().Set("X-NetBranch-Receipt", receipt)
	w.WriteHeader(http.StatusNoContent)
	if controller.Flush() != nil {
		panic(http.ErrAbortHandler)
	}
}
