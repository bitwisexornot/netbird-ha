// up_daemon_test.go|client/cmd/up_daemon_test.go|rev 2.1.0
package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// The retired command paths must refuse before daemon contact or profile
// mutation. Provisioning a private setup grant does not change this result.
func TestUpDaemon(t *testing.T) {
	oldKey, oldPath, oldProfile, oldAddr, oldExtend := setupKey, setupKeyPath, profileName, daemonAddr, extendSessionFlag
	defer func() {
		setupKey, setupKeyPath, profileName, daemonAddr, extendSessionFlag = oldKey, oldPath, oldProfile, oldAddr, oldExtend
	}()
	daemonAddr = "tcp://127.0.0.1:0"
	profileName = "must-not-be-created"
	for _, cmd := range []*cobra.Command{loginCmd, upCmd} {
		for _, opts := range [][2]string{{"legacy-value", ""}, {"", "/missing/retired-key"}} {
			setupKey, setupKeyPath = opts[0], opts[1]
			for _, extend := range []bool{false, true} {
				extendSessionFlag = extend
				err := cmd.RunE(cmd, nil)
				if err == nil || !strings.Contains(err.Error(), "legacy setup keys are unavailable") || strings.Contains(err.Error(), "legacy-value") {
					t.Fatalf("%s did not reject retired enrollment before I/O", cmd.Name())
				}
			}
		}
	}
}
