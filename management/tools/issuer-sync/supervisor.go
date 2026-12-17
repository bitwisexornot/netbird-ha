// supervisor.go|management/tools/issuer-sync/supervisor.go|rev 4.2.0
//go:build unix

package main

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate"
)

// A temporary local DB or transport failure must not consume systemd's start
// burst and permanently kill a healthy stream. Restart only the complete,
// read-only-verified reader lifecycle. No retry changes an anchor, signed
// cursor, deadline or latch; Run reacquires a fresh connection and stream lock,
// fences the projection and checks the retained state before reopening.
func superviseReader(ctx context.Context, action string, attempt func(context.Context) error) error {
	if action != "run" {
		return attempt(ctx)
	}
	delay := time.Second
	// A stop requested by the service manager is a normal shutdown.
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		err := attempt(ctx)
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		if !errors.Is(err, issuerstate.ErrUnavailable) {
			return err
		}
		log.Print("issuer reader temporarily unavailable; retrying complete protected startup")
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		delay = min(5*time.Second, 2*delay)
	}
}
