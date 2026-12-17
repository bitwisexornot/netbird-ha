// readplan.go|management/internal/readplan/readplan.go|rev 4.2.0
// Package readplan bounds join enumeration for deeply nested authority views.
package readplan

import (
	"context"
	"database/sql"
	"errors"

	"gorm.io/gorm"
)

// ErrUnavailable signals that a safe transaction or query plan was unavailable.
// The caller retains its own error for failures returned by the read callback.
var ErrUnavailable = errors.New("authority read plan unavailable")

// Set limits planning of subsequent statements in the current transaction.
// Only call with an already open transaction. No relation, predicate or
// deadline is removed, and a pooled session never receives new defaults.
func Set(ctx context.Context, db gorm.ConnPool) error {
	if _, err := db.ExecContext(ctx, `SELECT set_config('join_collapse_limit','1',true),set_config('from_collapse_limit','1',true)`); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Do keeps the settings and the projection on the same PostgreSQL session.
// A new transaction is read-only. In a caller transaction, roll back to the
// savepoint even when the query fails. A cancelled caller transaction must
// be rolled back by its owner, just as for any interrupted SQL statement.
func Do(ctx context.Context, db gorm.ConnPool, read func(gorm.ConnPool) error) error {
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	if _, ok := db.(gorm.TxCommitter); ok {
		if _, err := db.ExecContext(ctx, "SAVEPOINT netbranch_exact_read_plan"); err != nil {
			return ErrUnavailable
		}
		result := Set(ctx, db)
		if result == nil {
			result = read(db)
		}
		if ctx.Err() != nil {
			return ErrUnavailable
		}
		if _, err := db.ExecContext(ctx, "ROLLBACK TO SAVEPOINT netbranch_exact_read_plan"); err != nil {
			return ErrUnavailable
		}
		if _, err := db.ExecContext(ctx, "RELEASE SAVEPOINT netbranch_exact_read_plan"); err != nil {
			return ErrUnavailable
		}
		return result
	}
	// No setting is applied on a pool outside a transaction.
	var tx gorm.ConnPool
	var err error
	switch pool := db.(type) {
	case gorm.TxBeginner:
		tx, err = pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	case gorm.ConnPoolBeginner:
		tx, err = pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	default:
		return ErrUnavailable
	}
	if err != nil {
		return ErrUnavailable
	}
	done, ok := tx.(gorm.TxCommitter)
	if !ok {
		return ErrUnavailable
	}
	// Always release an unfinished read, preserving the original callback or
	// commit error. A completed transaction already rejects Rollback.
	defer func() { _ = done.Rollback() }()
	if err := Set(ctx, tx); err != nil {
		return err
	}
	if err := read(tx); err != nil {
		return err
	}
	if err := done.Commit(); err != nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}
