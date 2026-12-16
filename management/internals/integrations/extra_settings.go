// Adapted for the NetBranch module on 2026-12-16. See NOTICE and LICENSE.
package integrations

import (
	"context"

	"github.com/bitwisexornot/netbranch/management/server/activity"
	"github.com/bitwisexornot/netbranch/management/server/types"

	"github.com/bitwisexornot/netbranch/management/server/integrations/extra_settings"
)

type ManagerImpl struct {
}

func NewManager(eventStore activity.Store) extra_settings.Manager {
	return &ManagerImpl{}
}

func (m *ManagerImpl) GetExtraSettings(ctx context.Context, accountID string) (*types.ExtraSettings, error) {
	return &types.ExtraSettings{}, nil
}

func (m *ManagerImpl) UpdateExtraSettings(ctx context.Context, accountID, userID string, accountExtraSettings *types.ExtraSettings) (bool, error) {
	return false, nil
}
