// delivery_test.go|management/server/workload/delivery_test.go|rev 4.0.0
package workload

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

type boundedReply struct {
	*httptest.ResponseRecorder
	until time.Time
	short bool
}

func (b *boundedReply) SetWriteDeadline(d time.Time) error { b.until = d; return nil }
func (b *boundedReply) Write(data []byte) (int, error) {
	if b.short {
		return b.ResponseRecorder.Write(data[:1])
	}
	return b.ResponseRecorder.Write(data)
}

func TestDeliveryBudget(t *testing.T) {
	for _, mode := range []string{"ok", "expired", "withdrawn", "short", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			b := &boundedReply{ResponseRecorder: httptest.NewRecorder(), short: mode == "short"}
			now := time.Now()
			until := now.Add(time.Minute)
			if mode == "expired" {
				until = now
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "cancel" {
				cancel()
			}
			err := deliver(ctx, b, []byte("{}"), until.UnixMilli(), func() bool { return mode != "withdrawn" })
			if mode == "ok" {
				if err != nil || !b.Flushed || b.Body.String() != "{}" || b.until.After(time.Now().Add(250*time.Millisecond)) {
					t.Fatal("unbounded disclosure")
				}
			} else if err == nil || b.Flushed || (mode != "short" && b.Body.Len() != 0) {
				t.Fatal("invalid delivery")
			}
		})
	}
}
