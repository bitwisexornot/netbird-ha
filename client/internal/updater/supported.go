// supported.go|client/internal/updater/supported.go|rev 4.1.0
package updater

import "github.com/bitwisexornot/netbranch/client/internal/updater/installer"

func isAutoUpdateSupported() bool { return installer.SelfUpdateEnabled() }
