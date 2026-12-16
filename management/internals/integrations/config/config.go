// Adapted for the NetBranch module on 2026-12-16. See NOTICE and LICENSE.
package config

import (
	"github.com/bitwisexornot/netbranch/management/server/types"
	"github.com/bitwisexornot/netbranch/shared/management/proto"
)

func ExtendNetBranchConfig(peerID string, peerGroups []string, config *proto.NetbranchConfig, extraSettings *types.ExtraSettings) *proto.NetbranchConfig {
	return config
}
