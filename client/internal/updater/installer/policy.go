// policy.go|client/internal/updater/installer/policy.go|rev 4.1.0
package installer

import "errors"

// NetBranch distributes source only. There is no enrolled signing root,
// installer channel or trusted public updater service for this release.
const signingKeysBaseURL = ""

var ErrSelfUpdateDisabled = errors.New("self-update disabled, use a reviewed source build")

func SelfUpdateEnabled() bool { return signingKeysBaseURL != "" }
