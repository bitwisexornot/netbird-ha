package roles

import (
	"github.com/bitwisexornot/netbranch/management/server/permissions/operations"
	"github.com/bitwisexornot/netbranch/management/server/types"
)

var Owner = RolePermissions{
	Role: types.UserRoleOwner,
	AutoAllowNew: map[operations.Operation]bool{
		operations.Read:   true,
		operations.Create: true,
		operations.Update: true,
		operations.Delete: true,
	},
}
