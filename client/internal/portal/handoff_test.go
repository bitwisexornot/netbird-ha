// handoff_test.go|client/internal/portal/handoff_test.go|rev 2.0.0
package portal

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestHandoffVersionAndDeadline(t *testing.T) {
	now := time.Now()
	good := NewHandoff(true, now.Add(time.Minute))
	if _, err := handoffDeadline(good, true, now); err != nil {
		t.Fatal(err)
	}
	for _, stale := range []string{"", strings.Split(good, ".")[3], strings.Replace(good, "native-v2", "native-v1", 1), NewHandoff(false, now.Add(time.Minute)), NewHandoff(true, now.Add(125*time.Second)), NewHandoff(true, now)} {
		if _, err := handoffDeadline(stale, true, now); err == nil {
			t.Fatal("accepted stale or mismatched handoff")
		}
		if err := InteractiveHandoff(context.Background(), "https://unreachable.invalid", stale, true, nil, nil); err == nil || err == ErrSite {
			t.Fatal("inspected site before pairing")
		}
	}
}

func TestForegroundLockCancels(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchForeground(ctx, cancel, func() bool { return false })
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("lock did not cancel credential collection")
	}
}
