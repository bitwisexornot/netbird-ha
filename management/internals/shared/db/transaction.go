// transaction.go|management/internals/shared/db/transaction.go|rev 2.0.0

package db

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
)

// Tx is an open transaction handed to repository calls; nil means autocommit.
type Tx struct {
	db *gorm.DB
}

type writeAuthorityKey struct{}
type WriteAuthority func(context.Context, gorm.ConnPool) error

// WithWriteAuthority binds the verified principal to shared store operations.
// Callers obtain the callback from the request's independent verifier.
func WithWriteAuthority(ctx context.Context, check WriteAuthority) context.Context {
	return context.WithValue(ctx, writeAuthorityKey{}, check)
}

// RunInTx runs fn in one transaction that commits when fn returns nil and rolls
// back otherwise, bounded by the configured transaction timeout.
func (c *Conn) RunInTx(ctx context.Context, fn func(tx *Tx) error) error {
	timeoutCtx, cancel := context.WithTimeout(ctx, c.txTimeout)
	defer cancel()

	startTime := time.Now()
	tx := c.db.WithContext(timeoutCtx).Begin()
	if tx.Error != nil {
		return tx.Error
	}
	defer func() {
		if r := recover(); r != nil {
			tx.Rollback()
			panic(r)
		}
	}()

	if err := c.applyStatementTimeouts(tx); err != nil {
		tx.Rollback()
		return err
	}

	check, guarded := ctx.Value(writeAuthorityKey{}).(WriteAuthority)
	if guarded {
		if err := check(timeoutCtx, tx.Statement.ConnPool); err != nil {
			tx.Rollback()
			return err
		}
	}
	if err := fn(&Tx{db: tx}); err != nil {
		tx.Rollback()
		c.logIfTimedOut(ctx, timeoutCtx, err, "transaction", startTime)
		return err
	}

	if guarded {
		if err := check(timeoutCtx, tx.Statement.ConnPool); err != nil {
			tx.Rollback()
			return err
		}
	}
	if err := tx.Commit().Error; err != nil {
		c.logIfTimedOut(ctx, timeoutCtx, err, "transaction commit", startTime)
		return err
	}

	log.WithContext(ctx).Tracef("transaction took %v", time.Since(startTime))
	if c.metrics != nil {
		c.metrics.CountTransactionDuration(time.Since(startTime))
	}
	return nil
}

func (c *Conn) applyStatementTimeouts(tx *gorm.DB) error {
	if c.engine != PostgresStoreEngine {
		return nil
	}
	if err := tx.Exec("SET LOCAL statement_timeout = '1min'").Error; err != nil {
		return fmt.Errorf("failed to set statement timeout: %w", err)
	}
	if err := tx.Exec("SET LOCAL lock_timeout = '1min'").Error; err != nil {
		return fmt.Errorf("failed to set lock timeout: %w", err)
	}
	return nil
}

func (c *Conn) logIfTimedOut(ctx, timeoutCtx context.Context, err error, phase string, startTime time.Time) {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(timeoutCtx.Err(), context.DeadlineExceeded) {
		log.WithContext(ctx).Warnf("%s exceeded %s timeout after %v, stack: %s", phase, c.txTimeout, time.Since(startTime), debug.Stack())
	}
}
