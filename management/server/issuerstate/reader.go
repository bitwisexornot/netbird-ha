// reader.go|management/server/issuerstate/reader.go|rev 4.2.0

package issuerstate

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"log"
	"math/rand/v2"
	"time"
)

func nowMS() int64 { return time.Now().UnixMilli() }

// Floor is a separately protected owner record kept outside the restored writer.
type Floor struct {
	Scope            Scope  `json:"scope"`
	DeploymentSHA256 string `json:"deploymentSHA256"`
	MinimumCursor    int64  `json:"minimumCursor"`
	MinimumDigest    string `json:"minimumDigest"`
	MinimumIssuedMS  int64  `json:"minimumIssuedMS"`
	MinimumEpoch     int64  `json:"minimumKeyEpoch"`
	MinimumKeyset    string `json:"minimumKeyset"`
	ValidUntil       int64  `json:"validUntilMS"`
}

func (c Config) floor() (Floor, error) {
	var f Floor
	data, e := transport.ReadFile(c.FloorFile, false)
	if e != nil || transport.Decode(data, &f) != nil || f.Scope != c.Scope || !transport.Digest(f.DeploymentSHA256) || f.DeploymentSHA256 == Zero ||
		f.MinimumCursor < 0 || !transport.Digest(f.MinimumDigest) || (f.MinimumCursor == 0) != (f.MinimumDigest == Zero) || f.MinimumIssuedMS < 0 ||
		f.MinimumEpoch <= 0 || !transport.Digest(f.MinimumKeyset) || f.MinimumKeyset == Zero || f.ValidUntil <= nowMS()+c.UncertaintyMS {
		return Floor{}, ErrInvalid
	}
	return f, nil
}

// Anchor commits to the complete reviewed reader configuration.
func (c Config) Anchor() string { return c.hash() }

func (c Config) hash() string { b, _ := json.Marshal(c); return transport.SHA256(b) }

type worker struct {
	*reader
	db  *sql.Conn
	cfg Config
}

func (w *worker) rollback(t *sql.Tx) {
	if err := t.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		log.Print("issuer transaction rollback unconfirmed, retiring database session")
		_ = w.db.Raw(func(any) error { return driver.ErrBadConn })
	}
}

func (w *worker) transaction(ctx context.Context, fn func(*sql.Tx) error) error {
	t, e := w.db.BeginTx(ctx, nil)
	if e != nil {
		return ErrUnavailable
	}
	defer w.rollback(t)
	var id string
	if e = t.QueryRowContext(ctx, `SELECT stream_id FROM issuer_scope WHERE stream_id=$1 AND anchor_digest=$2 FOR UPDATE`, w.scope.StreamID, w.cfg.hash()).Scan(&id); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return ErrDenied
		}
		return ErrUnavailable
	}
	if e = fn(t); e != nil {
		return e
	}
	return t.Commit()
}

func (w *worker) init(ctx context.Context) error { return w.enroll(ctx, false) }
func (w *worker) enroll(ctx context.Context, enable bool) error {
	f, e := w.cfg.floor()
	if e != nil {
		return e
	}
	t, e := w.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if e != nil {
		return e
	}
	defer w.rollback(t)
	s := w.scope
	if !w.cfg.validSponsors() {
		return ErrInvalid
	}
	if enable {
		if len(w.cfg.Sponsors) == 0 {
			return ErrInvalid
		}
		old := w.cfg
		old.Sponsors = nil
		res, err := t.ExecContext(ctx, `UPDATE issuer_scope SET anchor_digest=$1 WHERE stream_id=$2 AND blocked AND anchor_digest=$3
       AND cursor=acknowledged AND NOT fault AND NOT EXISTS(SELECT FROM issuer_sponsors WHERE stream_id=$2)`, w.cfg.hash(), s.StreamID, old.hash())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrDenied
		}
	}
	var id string
	e = t.QueryRowContext(ctx, `INSERT INTO issuer_scope(stream_id,deployment_id,org_id,issuer,audience,epoch,anchor_digest,reader_leaf)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8 FROM authority_deployment d JOIN authority_site site ON site.singleton
 WHERE d.id AND d.deployment_id=$2 AND d.organization_id=$3 AND d.config_digest=$9 AND site.issuer=$4 AND site.version=2
 AND CASE $5::text WHEN 'netbranch-cli' THEN d.cli_stream=$1 WHEN 'netbranch-dashboard' THEN d.dashboard_stream=$1 ELSE true END
 ON CONFLICT(stream_id) DO UPDATE SET anchor_digest=excluded.anchor_digest WHERE issuer_scope.anchor_digest=excluded.anchor_digest
 RETURNING stream_id`, s.StreamID, s.DeploymentID, s.OrgID, s.Issuer, s.Audience, s.Epoch, w.cfg.hash(), w.cfg.Transport.ClientSHA256, f.DeploymentSHA256).Scan(&id)
	if e != nil {
		return e
	}
	for _, x := range w.cfg.Sponsors {
		if _, err := t.ExecContext(ctx, `INSERT INTO issuer_sponsors(stream_id,credential,subject,policy_sha256,credential_revision,peer_sha256)
      VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, id, x.ID, x.Subject, x.Policy, x.Revision, x.Peer); err != nil {
			return err
		}
		var bound bool
		if err := t.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM issuer_sponsors WHERE stream_id=$1 AND credential=$2
       AND subject=$3 AND policy_sha256=$4 AND credential_revision=$5 AND peer_sha256 IS NOT DISTINCT FROM $6)`, id, x.ID, x.Subject, x.Policy, x.Revision, x.Peer).Scan(&bound); err != nil || !bound {
			return ErrDenied
		}
	}
	for _, m := range w.cfg.Mappings {
		if !validUUID(m.Connector) || !validUUID(m.Resource) || !transport.Digest(m.Label) || m.Account == "" || m.Group == "" || m.Version <= 0 {
			return ErrInvalid
		}
		res, err := t.ExecContext(ctx, `INSERT INTO issuer_group_map(stream_id,account_id,connector_id,resource_id,mapping_version,label_sha256,group_id)
   SELECT $1,$2,$3,$4,$5,$6,$7 FROM authority_groups a WHERE a.account_id=$2 AND a.group_id=$7
   AND encode(sha256(convert_to(a.label,'UTF8')),'hex')=$6
   ON CONFLICT(stream_id,account_id,resource_id) DO UPDATE SET group_id=excluded.group_id
   WHERE issuer_group_map.group_id=excluded.group_id AND issuer_group_map.connector_id=excluded.connector_id
    AND issuer_group_map.mapping_version=excluded.mapping_version AND issuer_group_map.label_sha256=excluded.label_sha256`,
			id, m.Account, m.Connector, m.Resource, m.Version, m.Label, m.Group)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrDenied
		}
	}
	return t.Commit()
}

const (
	readerStartupBudget          = 5 * time.Second
	readerIdleSessionLimitMS     = 15000
	readerIdleTransactionLimitMS = 45000
)

// A dedicated reader session is never reusable. Session-local timeout policy
// and any ambiguously retained advisory lock must not reach another pool user.
func retireReaderSession(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = conn.Close()
}

// PostgreSQL, not the reader's TCP connection, owns session-level advisory
// locks. A disconnected client can leave an idle backend (and its lock) alive
// indefinitely. Bound idle ownership on the dedicated session before locking;
// retain any stricter configured limit. The normal remote call budget is 8s,
// and each successful or refused exchange returns to SQL before another call.
// An in-transaction timeout applies only to idle time, not active statements;
// the retained projection verification may legitimately take 45s.
func configureReaderIdleLimits(ctx context.Context, conn *sql.Conn) error {
	var ok bool
	err := conn.QueryRowContext(ctx, `SELECT
 pg_catalog.set_config('idle_session_timeout',
  (CASE WHEN a.setting::bigint=0 THEN $1::bigint ELSE least(a.setting::bigint,$1::bigint) END)::text || 'ms',false) IS NOT NULL
 AND pg_catalog.set_config('idle_in_transaction_session_timeout',
  (CASE WHEN b.setting::bigint=0 THEN $2::bigint ELSE least(b.setting::bigint,$2::bigint) END)::text || 'ms',false) IS NOT NULL
 FROM pg_catalog.pg_settings a CROSS JOIN pg_catalog.pg_settings b
 WHERE a.name='idle_session_timeout' AND a.unit='ms'
 AND b.name='idle_in_transaction_session_timeout' AND b.unit='ms'`,
		readerIdleSessionLimitMS, readerIdleTransactionLimitMS).Scan(&ok)
	if err != nil || !ok {
		return ErrUnavailable
	}
	// Observe the effective values in a separate statement. An unsupported,
	// refused or unexpectedly disabled timeout must not precede lock ownership.
	err = conn.QueryRowContext(ctx, `SELECT count(*)=2 AND coalesce(bool_and(unit='ms' AND setting::bigint BETWEEN 1 AND
 CASE name WHEN 'idle_session_timeout' THEN $1::bigint ELSE $2::bigint END),false)
 FROM pg_catalog.pg_settings WHERE name IN ('idle_session_timeout','idle_in_transaction_session_timeout')`,
		readerIdleSessionLimitMS, readerIdleTransactionLimitMS).Scan(&ok)
	if err != nil || !ok {
		return ErrUnavailable
	}
	return nil
}

// Acquire a dedicated, durable writer session and its advisory lock within
// one bounded startup budget. The dial timeout alone does not bound pool
// checkout or SQL responses. A failed or late lock response may have taken
// the session lock server-side, so that physical connection must not return
// to the pool. The budget ends on successful acquisition, not during cycles.
func acquireReaderSession(ctx context.Context, db *sql.DB, streamID string) (*sql.Conn, error) {
	startup, cancel := context.WithTimeout(ctx, readerStartupBudget)
	defer cancel()
	deadline, _ := startup.Deadline()
	late := func() bool { return startup.Err() != nil || !time.Now().Before(deadline) }
	conn, e := db.Conn(startup)
	if e != nil {
		return nil, readerStage("database connection", e)
	}
	accepted := false
	defer func() {
		if !accepted {
			retireReaderSession(conn)
		}
	}()
	if late() {
		return nil, readerStage("database connection", ErrUnavailable)
	}
	// An asynchronous or non-durable database acknowledgment cannot prove
	// a committed import to an external party.
	var durable bool
	if e = conn.QueryRowContext(startup, `SELECT NOT pg_is_in_recovery() AND
 current_setting('transaction_read_only')='off' AND current_setting('fsync')='on'
 AND current_setting('synchronous_commit') IN ('on','remote_apply','remote_write')
 AND current_setting('transaction_isolation')='read committed'`).Scan(&durable); e != nil || late() {
		return nil, readerStage("database durability check", ErrUnavailable)
	}
	if !durable {
		return nil, readerStage("database durability check", ErrUnavailable)
	}
	if e = configureReaderIdleLimits(startup, conn); e != nil || late() {
		return nil, readerStage("database idle ownership limits", ErrUnavailable)
	}
	var owner bool
	e = conn.QueryRowContext(startup, `SELECT pg_try_advisory_lock(hashtextextended($1,0))`, "issuerstate/2/"+streamID).Scan(&owner)
	if e != nil || late() {
		return nil, readerStage("exclusive stream lock", ErrUnavailable)
	}
	if !owner {
		return nil, readerStage("exclusive stream lock", ErrUnavailable)
	}
	accepted = true
	return conn, nil
}

// Run holds a dedicated session-level lock across remote exchanges. No network
// operation is performed while the shared Management transaction is open.
func Run(ctx context.Context, db *sql.DB, c Config, action string) error {
	r, e := c.reader()
	if e != nil {
		return e
	}
	if action != "enable-sponsors" && action != "init" && action != "once" && action != "run" && action != "snapshot" {
		return ErrInvalid
	}
	conn, e := acquireReaderSession(ctx, db, c.Scope.StreamID)
	if e != nil {
		return e
	}
	defer retireReaderSession(conn)
	defer func() {
		cancelCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		var released bool
		if err := conn.QueryRowContext(cancelCtx, `SELECT pg_advisory_unlock(hashtextextended($1,0))`, "issuerstate/2/"+c.Scope.StreamID).Scan(&released); err != nil || !released {
			log.Print("issuer lock release unconfirmed, retiring database session")
		}
	}()
	w := worker{r, conn, c}
	if action == "init" || action == "enable-sponsors" {
		return redact(w.enroll(ctx, action == "enable-sponsors"))
	}
	if e = w.close(false); e != nil {
		return readerStage("initial authorization fence", e)
	}
	// A selective database restore must not reopen a complete-looking
	// cursor while its terminal projections or outbox records are absent.
	// Verify once while admission is closed and the advisory lock is held.
	// The bounded active-cycle path does not repeat this history scan.
	verifyCtx, cancelVerify := context.WithTimeout(ctx, 45*time.Second)
	e = w.transaction(verifyCtx, func(t *sql.Tx) error {
		return verifyRetainedProjection(verifyCtx, t, w.scope)
	})
	cancelVerify()
	if e != nil {
		if errors.Is(e, ErrGap) {
			if fenceErr := w.close(true); fenceErr != nil {
				return readerStage("retained-state fault fence", fenceErr)
			}
		}
		return readerStage("retained projection verification", e)
	}
	if action == "run" {
		defer func() {
			if err := w.close(false); err != nil {
				log.Print("issuer shutdown fence unconfirmed, waiting for deadline")
			}
		}()
	}
	for {
		budget := 45 * time.Second
		if action == "snapshot" {
			budget = 2 * time.Hour
		}
		cycle, cancel := context.WithTimeout(ctx, budget)
		e = w.cycle(cycle, action == "snapshot")
		cancel()
		if e != nil {
			latch := errors.Is(e, ErrGap) || errors.Is(e, ErrInvalid) || errors.Is(e, transport.ErrInvalid) || errors.Is(e, transport.ErrConflict)
			if closeErr := w.close(latch); closeErr != nil {
				return readerStage("cycle authorization fence", closeErr)
			}
			if latch {
				return redact(e)
			}
		}
		if action != "run" {
			return redact(e)
		}
		if e != nil {
			log.Printf("reader paused, local authorization closed (%v)", redact(e))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(1900*time.Millisecond + time.Duration(rand.IntN(201))*time.Millisecond):
		}
	}
}

// Only fixed phase labels and the sanitized outcome are logged. Driver,
// configuration, identity and transport data never cross this boundary.
func readerStage(phase string, err error) error {
	result := redact(err)
	log.Printf("issuer reader %s: %v", phase, result)
	return result
}
func redact(err error) error {
	if err == nil {
		return nil
	}
	for _, kind := range []error{ErrDenied, ErrInvalid, ErrGap, transport.ErrConflict, transport.ErrRefused, transport.ErrInvalid} {
		if errors.Is(err, kind) {
			return kind
		}
	}
	return ErrUnavailable
}
func (w *worker) close(latch bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, e := w.db.ExecContext(ctx, `UPDATE issuer_scope SET blocked=true,fault=fault OR $1 WHERE stream_id=$2 AND anchor_digest=$3`, latch, w.scope.StreamID, w.cfg.hash())
	if e != nil {
		return e
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrDenied
	}
	return nil
}
