// Package database implements AI.md PART 10 (DATABASE & CLUSTER) for redxt:
// pooled connections, the idempotent self-creating schema, query helpers with
// the PART 10 timeout budgets, the app_secrets row layer, and the cluster
// heartbeat and primary-election model.
//
// Three rules from PART 10 govern everything here:
//
//   - The current schema is declared directly by CREATE TABLE and CREATE INDEX
//     statements. A separate ordered migration list is empty during the reset
//     period, and its runner performs no reads or writes while empty.
//   - Every query carries a timeout. The class-specific budgets live in
//     query.go.
//   - State is split into two logical stores: server.db holds server and
//     instance state, while users.db holds accounts, organizations, and
//     org-owned DNS data. SQLite uses two files; remote SQL uses the same
//     distinct table sets in the configured database.
//
// SQLite, remote libSQL, PostgreSQL, MySQL/MariaDB, and SQL Server are
// compiled into this build using pure-Go drivers, preserving CGO_ENABLED=0.
//
// SECURITY: every statement in this package binds user-controlled values as
// parameters. The only strings interpolated into SQL are compile-time constant
// table and column names inside the schema DDL.
package database

import (
	"context"
	"database/sql"
	"strings"

	_ "modernc.org/sqlite"
)

// Driver names accepted by Open.
const (
	// DriverSQLite is the pure-Go SQLite driver registered by
	// modernc.org/sqlite. The registered database/sql driver name is
	// "sqlite", not "sqlite3".
	DriverSQLite = "sqlite"
	// DriverPostgres names the PostgreSQL driver from server.yml.
	DriverPostgres = "postgres"
	// DriverMySQL names the MySQL/MariaDB driver from server.yml.
	DriverMySQL = "mysql"
	// DriverMSSQL names the Microsoft SQL Server driver from server.yml.
	DriverMSSQL = "mssql"
	// DriverLibSQL names the libSQL driver from server.yml.
	DriverLibSQL = "libsql"
)

// Database file names for the two SQLite stores mandated by PART 10.
const (
	// ServerDBFile holds server and instance state: secrets, configuration,
	// admin sessions, cluster membership, rate limiting, auditing, scheduling,
	// instance-wide DNS policy objects, agents, and agent metrics.
	ServerDBFile = "server.db"
	// UsersDBFile holds accounts, organizations, and every org-owned record:
	// unified API tokens, zones, records, keys, DDNS hosts, redirects, and query logs.
	UsersDBFile = "users.db"
)

// DB is a pooled handle to one of the application's databases.
//
// It embeds *sql.DB so callers may use the standard library directly, and adds
// the driver and store name so helpers can adapt statements and error messages
// without re-reading the configuration.
type DB struct {
	*sql.DB

	// driver is the registered database/sql driver name.
	driver string
	// name is the logical store name, "server" or "users".
	name string
	// path is the resolved on-disk location for a file-backed driver. It is
	// empty for network drivers.
	path string
}

// Driver returns the registered database/sql driver name backing this handle.
func (d *DB) Driver() string {
	return d.driver
}

// Name returns the logical store name, "server" or "users".
func (d *DB) Name() string {
	return d.name
}

// Path returns the on-disk file backing this handle, or an empty string for a
// network-backed driver.
func (d *DB) Path() string {
	return d.path
}

// IsSQLite reports whether this handle is backed by the pure-Go SQLite driver.
func (d *DB) IsSQLite() bool {
	return d.driver == DriverSQLite
}

// HasApplicationTables reports whether a store already contains application
// tables. An empty database is a first start, not stale application state.
func HasApplicationTables(ctx context.Context, db *DB) (bool, error) {
	if db == nil {
		return false, nil
	}
	if db.IsSQLite() {
		tables, err := sqliteTableNames(ctx, db.DB)
		if err != nil {
			return false, err
		}
		applicationTables, err := applicationSchemaTableNames(db.Name())
		if err != nil {
			return false, err
		}
		for name := range tables {
			if _, exists := applicationTables[strings.ToLower(name)]; exists {
				return true, nil
			}
		}
		return false, nil
	}
	tables, err := remoteTableNames(ctx, db)
	if err != nil {
		return false, err
	}
	for name := range tables {
		if strings.HasPrefix(name, "srv_") || strings.HasPrefix(name, "usr_") {
			return true, nil
		}
	}
	return false, nil
}

// Close releases the pool. It is safe to call on a nil handle so shutdown
// paths do not need to guard a database that never opened.
func (d *DB) Close() error {
	if d == nil || d.DB == nil {
		return nil
	}
	return d.DB.Close()
}
