// input.go | client/internal/portal/input.go | rev 4.1.0
package portal

import (
	"context"
	"errors"
	"fmt"
	"github.com/bitwisexornot/netbranch/shared/auth/jwt"
	"github.com/google/uuid"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Keep secret fields in the foreground process. The desktop webview and the
// daemon receive neither the password nor the factor.
type Prompt func(ctx context.Context, origin, subject string) (Credentials, error)

var active atomic.Bool

// PeerDigest is computed only by the process owning the private key.
// Only this public commitment is included in a local handoff or portal POST.
func PeerDigest(private string) (string, error) {
	key, err := wgtypes.ParseKey(private)
	if err != nil || key == (wgtypes.Key{}) || key.String() != private {
		return "", ErrSite
	}
	return jwt.PeerSHA256(key.PublicKey().String())
}

func Interactive(ctx context.Context, management, private string, prompt Prompt, submit func(context.Context, string) error) error {
	digest, err := PeerDigest(private)
	if err != nil {
		return err
	}
	return interactive(ctx, management, digest, prompt, submit)
}

func interactive(ctx context.Context, management, digest string, prompt Prompt, submit func(context.Context, string) error) error {
	return foreground(ctx, management, prompt, false, func(ctx context.Context, site *Site, c Credentials, probe func() bool) error {
		return site.Enroll(ctx, c, digest, func(ctx context.Context, proof string) error {
			if ctx.Err() != nil || !site.current(ctx) || !probe() {
				return ErrStale
			}
			return submit(ctx, proof)
		})
	})
}

func foreground(ctx context.Context, management string, prompt Prompt, dashboard bool, action func(context.Context, *Site, Credentials, func() bool) error) error {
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
	origin := site.Origin()
	if dashboard {
		origin = site.config.Identity.DashboardOrigin
	}
	c, err := prompt(ctx, origin, site.Subject())
	if err != nil {
		return fmt.Errorf("foreground enrollment: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !site.current(ctx) || !probe() {
		return ErrStale
	}
	return action(ctx, site, c, probe)
}

// NewHandoff marks the paired daemon generation before the foreground
// process collects any credentials. The opaque component grants no authority
// outside the original, kernel-authenticated transport.
func NewHandoff(extend bool, expires time.Time, digest string) string {
	return fmt.Sprintf("native-v3.%t.%d.%s.%s", extend, expires.Unix(), uuid.NewString(), digest)
}

func handoffDeadline(handle string, extend bool, now time.Time) (time.Time, error) {
	bad := errors.New("requires an unexpired operation from the paired local daemon")
	fields := strings.Split(handle, ".")
	if len(fields) != 5 || !jwt.ValidPeerSHA256(fields[4]) || fields[0] != "native-v3" || fields[1] != strconv.FormatBool(extend) {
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
	return interactive(ctx, management, strings.Split(operation, ".")[4], prompt, submit)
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
