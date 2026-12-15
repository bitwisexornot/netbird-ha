// upgrade.go|management/server/authority/upgrade.go|rev 2.0.0

package authority

import (
	_ "embed"

	"github.com/netbirdio/netbird/management/server/issuerstate"
)

//go:embed upgrade.sql
var upgrade string

// UpgradeSQL is submitted as a single PostgreSQL batch inside a transaction.
// The caller serializes concurrent installers and verifies the signed plan.
func UpgradeSQL() string { return upgrade + "\n" + issuerstate.Schema }
