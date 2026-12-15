// schema.go|management/server/authority/schema.go|rev 1.0.0

package authority

import (
	"context"
	_ "embed"
	"strings"

	"gorm.io/gorm"
)

//go:embed schema.sql
var schema string

//go:embed fence.sql
var retirePrincipal string

// CreateSchema is reserved for the offline migration owner. It must be
// called in the same transaction as publication of the reviewed bindings.
func CreateSchema(ctx context.Context, db *gorm.DB) error {
	if !inTransaction(db) {
		return ErrUnavailable
	}
	for _, stmt := range strings.Split(schema, ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := db.Statement.ConnPool.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	for _, stmt := range []string{
		retirePrincipal,
		`CREATE TRIGGER authority_user_fence AFTER UPDATE OF blocked,pending_approval,is_service_user,role,account_id ON users
         FOR EACH ROW WHEN ((OLD.blocked,OLD.pending_approval,OLD.is_service_user,OLD.role,OLD.account_id)
         IS DISTINCT FROM (NEW.blocked,NEW.pending_approval,NEW.is_service_user,NEW.role,NEW.account_id))
         EXECUTE FUNCTION authority_retire_principal()`,
		`CREATE TRIGGER authority_binding_fence BEFORE UPDATE OF disabled ON authority_bindings
         FOR EACH ROW WHEN (OLD.disabled IS DISTINCT FROM NEW.disabled)
         EXECUTE FUNCTION authority_retire_principal()`,
	} {
		if _, err := db.Statement.ConnPool.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
