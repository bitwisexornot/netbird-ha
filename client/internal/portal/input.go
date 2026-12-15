// input.go | client/internal/portal/input.go | rev 1.0.0
package portal

import (
	"context"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Keep secret fields in the foreground process. The desktop webview and the
// daemon receive neither the password nor the factor.
type Prompt func(ctx context.Context, origin, subject string) (Credentials, error)

var active atomic.Bool

func Interactive(ctx context.Context, management string, prompt Prompt, submit func(context.Context, string) error) error {
	if !active.CompareAndSwap(false, true) {
		return ErrBusy
	}
	defer active.Store(false)
	ctx, cancel := context.WithTimeout(ctx, 110*time.Second)
	defer cancel()
	probe, closeSession, err := foregroundProbe(ctx)
	if err != nil {
		return err
	}
	defer closeSession()
	if !probe() {
		return ErrStale
	}
	go watchForeground(ctx, cancel, probe)
	site, err := Load(ctx, management)
	if err != nil {
		return err
	}
	c, err := prompt(ctx, site.Origin(), site.Subject())
	if err != nil {
		return fmt.Errorf("foreground enrollment: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !probe() {
		return ErrStale
	}
	return site.Enroll(ctx, c, func(ctx context.Context, proof string) error {
		if ctx.Err() != nil || !probe() {
			return ErrStale
		}
		return submit(ctx, proof)
	})
}

// NewHandoff marks the paired daemon generation before the foreground
// process collects any credentials. The opaque component grants no authority
// outside the original, kernel-authenticated transport.
func NewHandoff(extend bool, expires time.Time) string {
	return fmt.Sprintf("native-v2.%t.%d.%s", extend, expires.Unix(), uuid.NewString())
}

func handoffDeadline(handle string, extend bool, now time.Time) (time.Time, error) {
	bad := errors.New("requires an unexpired operation from the paired local daemon")
	fields := strings.Split(handle, ".")
	if len(fields) != 4 || fields[0] != "native-v2" || fields[1] != strconv.FormatBool(extend) {
		return time.Time{}, bad
	}
	id, err := uuid.Parse(fields[3])
	if err != nil || id.String() != fields[3] || id.Version() != 4 || id.Variant() != uuid.RFC4122 {
		return time.Time{}, bad
	}
	unix, err := strconv.ParseInt(fields[2], 10, 64)
	expires := time.Unix(unix, 0)
	if err != nil || strconv.FormatInt(unix, 10) != fields[2] || !expires.After(now) || expires.After(now.Add(2*time.Minute)) {
		return time.Time{}, bad
	}
	return expires, nil
}

func InteractiveHandoff(ctx context.Context, management, operation string, extend bool, prompt Prompt, submit func(context.Context, string) error) error {
	deadline, err := handoffDeadline(operation, extend, time.Now())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	return Interactive(ctx, management, prompt, submit)
}

// Detect lock, session changes, lost OS authority and long scheduler gaps
// (including suspend) while the prompt or portal exchange is outstanding.
func watchForeground(ctx context.Context, cancel context.CancelFunc, probe func() bool) {
	timer := time.NewTicker(300 * time.Millisecond)
	defer timer.Stop()
	last := time.Now().Round(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			now := time.Now().Round(0)
			if now.Before(last) || now.Sub(last) > 2*time.Second || !probe() {
				cancel()
				return
			}
			last = now
		}
	}
}
