// approval_test.go|management/tools/authority-upgrade/approval_test.go|rev 2.1.0
package main

import (
	"testing"
	"time"

	d "github.com/netbirdio/netbird/management/server/deployment"
)

func TestReviewBoundToBothApprovalWindows(t *testing.T) {
	now := time.Unix(1000, 0)
	initial := d.SHA([]byte("initial"))
	fresh := d.SHA([]byte("fresh"))
	v1 := d.Archived{CurrentBackup: initial, Expires: 1005}
	v2 := d.Archived{Plan: d.SHA([]byte("original")), CurrentBackup: fresh, Expires: 1010}
	for _, c := range []struct {
		label         string
		grant         d.Archived
		upgrade, want int64
		current       string
	}{
		{"initial", v1, 1012, 1005, ""},
		{"earlier upgrade", v2, 1008, 1008, fresh},
		{"earlier successor", v2, 1013, 1010, fresh},
		{"upgrade expired", v2, 1000, 0, ""},
		{"approval expired", d.Archived{CurrentBackup: initial, Expires: 1000}, 1012, 0, ""},
		{"unverified", d.Archived{}, 1012, 0, ""},
		{"backup substitution", d.Archived{CurrentBackup: fresh, Expires: 1010}, 1012, 0, ""},
	} {
		t.Run(c.label, func(t *testing.T) {
			plan := transition{Backup: initial, Expires: c.upgrade}
			err := plan.bindApproval(c.grant, now)
			if c.want == 0 {
				if err == nil {
					t.Fatal("unsafe review accepted")
				}
				return
			}
			if err != nil || plan.Expires != c.want || plan.CurrentBackup != c.current || plan.Backup != initial {
				t.Fatal("review commitments changed")
			}
		})
	}
}
