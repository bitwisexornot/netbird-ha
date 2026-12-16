// deployment.go|management/server/authority/deployment.go|rev 4.1.0
package authority

import (
	_ "embed"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate"
)

//go:embed deployment.sql
var deploymentDDL string

//go:embed endpoint_policy.sql
var endpointDDL string

//go:embed host.sql
var hostDDL string

// DeploymentSQL must run in the same transaction as CreateSchema.
func DeploymentSQL() string { return deploymentDDL + "\n" + issuerstate.Schema }

// CommissionSQL installs the fresh deployment and policy-controlled host projection.
func CommissionSQL() string { return DeploymentSQL() + "\n" + endpointDDL + "\n" + hostDDL }

// CommissionSchema binds the plan to the entire authority schema.
func CommissionSchema() string { return schema + "\n" + retirePrincipal + "\n" + CommissionSQL() }
