// objects_test.go|management/server/authority/objects_test.go|rev 2.1.0
package authority

import (
	"context"
	"testing"
	"time"
)

func TestAdmissionWait(t *testing.T) {
	for _, test := range []struct {
		name                  string
		wait, expiry          time.Duration
		cancel, late, success bool
	}{
		{"late", 12 * time.Millisecond, time.Minute, false, true, false},
		{"expiry", time.Second, 10 * time.Millisecond, false, true, false},
		{"cancel", time.Second, time.Minute, true, false, false},
		{"immediate", 0, time.Minute, false, false, true},
		{"zero-cap", 0, time.Minute, false, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			u := assertion()
			u.ExpiresAt = time.Now().Add(test.expiry)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			err := waitForRevision(ctx, &u, test.wait, func(ctx context.Context) (int64, error) {
				calls++
				end, ok := ctx.Deadline()
				if !ok || end.After(u.ExpiresAt) || test.wait == 0 && time.Until(end) > 250*time.Millisecond {
					t.Fatal("probe cap")
				}
				if test.cancel {
					cancel()
				}
				if test.late {
					<-ctx.Done()
				}
				return 1, nil
			})
			if (err == nil) != test.success || calls != 1 {
				t.Fatalf("approval %v calls %d", err, calls)
			}
		})
	}
}

func TestDeploymentObjects(t *testing.T) {
	_, db := fixture(t)
	ctx := t.Context()
	run := func(stmt string) {
		t.Helper()
		if err := db.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
	run(DeploymentSQL())
	check := func(want bool) {
		t.Helper()
		if verifyObjects(ctx, db.Statement.ConnPool, false) != want {
			t.Fatalf("schema verification expected %v", want)
		}
	}
	check(true)
	run("ALTER TABLE authority_tombstones DISABLE TRIGGER authority_tombstone_immutable")
	check(false)
	run("ALTER TABLE authority_tombstones ENABLE TRIGGER authority_tombstone_immutable")
	check(true)
	run("ALTER FUNCTION authority_log_receipt() RESET search_path")
	check(false)
}
