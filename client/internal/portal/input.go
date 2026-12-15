// input.go | client/internal/portal/input.go | rev 1.0.0
package portal

import (
	"context"
	"fmt"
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
	return site.Enroll(ctx, c, submit)
}
