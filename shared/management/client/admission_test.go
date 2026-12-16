// admission_test.go | shared/management/client/admission_test.go | rev 4.0.0
package client

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAdmissionDeadline(t *testing.T) {
	now := time.Now()
	live := &pendingMutation{Deadline: now.Add(time.Minute).Unix()}
	for _, tc := range []struct {
		name  string
		op    *pendingMutation
		bound time.Duration
	}{
		{"proof-only", nil, ConnectTimeout},
		{"interactive", live, 25 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			begin := time.Now()
			ctx, stop := admissionContext(t.Context(), tc.op)
			defer stop()
			deadline, ok := ctx.Deadline()
			if !ok || deadline.Before(begin.Add(tc.bound)) || deadline.After(time.Now().Add(tc.bound)) {
				t.Fatal("incorrect admission budget")
			}
		})
	}
	foreground, leave := context.WithTimeout(t.Context(), time.Second)
	defer leave()
	ctx, cancel := admissionContext(foreground, live)
	defer cancel()
	got, _ := ctx.Deadline()
	want, _ := foreground.Deadline()
	if !got.Equal(want) {
		t.Fatal("foreground bound ignored")
	}
	leave()
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("caller cancellation ignored")
	}
	expired, stop := admissionContext(t.Context(), &pendingMutation{Deadline: now.Add(-time.Second).Unix()})
	defer stop()
	if !errors.Is(expired.Err(), context.DeadlineExceeded) {
		t.Fatal("expired credential accepted")
	}
}
