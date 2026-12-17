// supervisor_test.go|management/tools/issuer-sync/supervisor_test.go|rev 4.2.0
//go:build unix

package main

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

func TestReaderSupervisorRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		start := time.Now()
		err := superviseReader(t.Context(), "run", func(context.Context) error {
			calls++
			if calls <= 4 {
				return issuerstate.ErrUnavailable
			}
			return nil
		})
		if err != nil || calls != 5 || time.Since(start) != 12*time.Second {
			t.Fatalf("protected retry budget changed: calls=%d duration=%s err=%v", calls, time.Since(start), err)
		}
	})
}
func TestReaderSupervisorTerminal(t *testing.T) {
	for _, terminal := range []error{issuerstate.ErrGap, issuerstate.ErrInvalid, issuerstate.ErrDenied, transport.ErrRefused, transport.ErrConflict, transport.ErrInvalid} {
		t.Run(terminal.Error(), func(t *testing.T) {
			calls := 0
			err := superviseReader(t.Context(), "run", func(context.Context) error { calls++; return terminal })
			if !errors.Is(err, terminal) || calls != 1 {
				t.Fatalf("terminal reader retried: calls=%d err=%v", calls, err)
			}
		})
	}
	calls := 0
	err := superviseReader(t.Context(), "once", func(context.Context) error { calls++; return issuerstate.ErrUnavailable })
	if !errors.Is(err, issuerstate.ErrUnavailable) || calls != 1 {
		t.Fatalf("one-shot reader retried: calls=%d err=%v", calls, err)
	}
}
func TestReaderSupervisorCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		calls := 0
		time.AfterFunc(500*time.Millisecond, cancel)
		err := superviseReader(ctx, "run", func(context.Context) error { calls++; return issuerstate.ErrUnavailable })
		if err != nil || calls != 1 {
			t.Fatalf("canceled reader retried: calls=%d err=%v", calls, err)
		}
	})
}

func TestReaderSupervisorStopBoundaries(t *testing.T) {
	for _, when := range []string{"before-start", "during-attempt"} {
		t.Run(when, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := 1
			if when == "before-start" {
				cancel()
				want = 0
			}
			calls := 0
			err := superviseReader(ctx, "run", func(context.Context) error {
				calls++
				cancel()
				return context.Canceled
			})
			if err != nil || calls != want {
				t.Fatalf("stop at %s: calls=%d want=%d err=%v", when, calls, want, err)
			}
		})
	}
}
