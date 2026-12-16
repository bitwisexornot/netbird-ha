package types

import "github.com/bitwisexornot/netbranch/management/internals/shared/db"

type Engine = db.Engine

const (
	PostgresStoreEngine        = db.PostgresStoreEngine
	FileStoreEngine     Engine = "jsonfile"
	SqliteStoreEngine          = db.SqliteStoreEngine
	MysqlStoreEngine    Engine = "mysql"
)
