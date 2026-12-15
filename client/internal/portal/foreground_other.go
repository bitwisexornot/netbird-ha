// foreground_other.go|client/internal/portal/foreground_other.go|rev 2.0.0
//go:build (!linux && !windows) || android

package portal

import (
	"context"
	"runtime"
)

func foregroundProbe(ctx context.Context) (func() bool, func(), error) {
	// On Android the Activity owns the independent pause/lock callbacks.
	if runtime.GOOS != "android" {
		return nil, nil, ErrStale
	}
	return func() bool { return ctx.Err() == nil }, func() {}, nil
}
