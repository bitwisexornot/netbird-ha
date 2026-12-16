//go:build android

package internal

import (
	"github.com/bitwisexornot/netbranch/client/internal/auth/sessionwatch"
	"github.com/bitwisexornot/netbranch/client/internal/peer"
)

func newSessionWatcher(recorder *peer.Status) sessionDeadlineWatcher {
	return sessionwatch.NewDeadlineOnly(recorder)
}
