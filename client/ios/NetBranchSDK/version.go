//go:build ios

package NetBranchSDK

import "github.com/bitwisexornot/netbranch/version"

// GoClientVersion returns the NetBranch Go client version that was baked into
// the framework at compile time via
// -ldflags "-X github.com/bitwisexornot/netbranch/version.version=<version>".
func GoClientVersion() string {
	return version.NetbranchVersion()
}
