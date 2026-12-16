package roles

import (
	"github.com/bitwisexornot/netbranch/management/server/permissions/modules"
	"github.com/bitwisexornot/netbranch/management/server/permissions/operations"
	"github.com/bitwisexornot/netbranch/management/server/types"
)

type RolePermissions struct {
	Role         types.UserRole
	Permissions  Permissions
	AutoAllowNew map[operations.Operation]bool
}

type Permissions map[modules.Module]map[operations.Operation]bool

var RolesMap = map[types.UserRole]RolePermissions{
	types.UserRoleOwner:             Owner,
	types.UserRoleAdmin:             Admin,
	types.UserRoleUser:              User,
	types.UserRoleAuditor:           Auditor,
	types.UserRoleNetworkAdmin:      NetworkAdmin,
	types.UserRoleAgentNetworkAdmin: AgentNetworkAdmin,
	types.UserRoleUsageViewer:       UsageViewer,
	types.UserRoleBillingAdmin:      BillingAdmin,
}
