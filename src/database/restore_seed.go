package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var restoreTablePattern = regexp.MustCompile(`(?i)CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)`)

// ErrRemoteRestoreTargetNotEmpty reports that application data appeared in
// a remote target before its restore seed could acquire exclusive table locks.
var ErrRemoteRestoreTargetNotEmpty = errors.New("database: remote restore target contains application data")

// RemoteApplicationData reports whether a shared remote database contains
// any row outside app_secrets in the server or users schema.
func RemoteApplicationData(ctx context.Context, db *DB) (bool, error) {
	if db == nil || db.IsSQLite() {
		return false, fmt.Errorf("database: remote application-data check requires a remote handle")
	}
	tables, err := remoteTableNames(ctx, db)
	if err != nil {
		return false, err
	}
	tablesFound := make([]string, 0, len(tables))
	for table := range tables {
		if (strings.HasPrefix(table, "srv_") || strings.HasPrefix(table, "usr_")) && table != "srv_app_secrets" {
			tablesFound = append(tablesFound, table)
		}
	}
	sort.Strings(tablesFound)
	for _, table := range tablesFound {
		if table == "srv_app_secrets" {
			continue
		}
		var found int
		if err := db.QueryRowContext(ctx, firstRowQuery(db, table)).Scan(&found); err == nil {
			return true, nil
		} else if err != sql.ErrNoRows {
			return false, fmt.Errorf("database: inspect remote table %s: %w", table, err)
		}
	}
	return false, nil
}

// RemoteAppSecretsPresent reports whether the shared app_secrets table has
// any row, including rows that are not part of the archive allowlist.
func RemoteAppSecretsPresent(ctx context.Context, db *DB) (bool, error) {
	if db == nil || db.IsSQLite() {
		return false, fmt.Errorf("database: remote secret check requires a remote handle")
	}
	tables, err := remoteTableNames(ctx, db)
	if err != nil {
		return false, err
	}
	if _, ok := tables["srv_app_secrets"]; !ok {
		return false, nil
	}
	var found int
	err = db.QueryRowContext(ctx, firstRowQuery(db, "srv_app_secrets")).Scan(&found)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("database: inspect remote app_secrets: %w", err)
	}
	return true, nil
}

// SeedRemoteFromSQLite copies a verified local server/users snapshot into an
// already initialized, empty remote database through its configured driver.
func SeedRemoteFromSQLite(ctx context.Context, target *DB, serverPath, usersPath string) error {
	if target == nil || target.IsSQLite() {
		return fmt.Errorf("database: restore seeding requires a remote target")
	}
	server, err := sql.Open(DriverSQLite, serverPath)
	if err != nil {
		return fmt.Errorf("database: open restored server snapshot: %w", err)
	}
	defer func() { _ = server.Close() }()
	users, err := sql.Open(DriverSQLite, usersPath)
	if err != nil {
		return fmt.Errorf("database: open restored users snapshot: %w", err)
	}
	defer func() { _ = users.Close() }()
	if err := server.PingContext(ctx); err != nil {
		return fmt.Errorf("database: read restored server snapshot: %w", err)
	}
	if err := users.PingContext(ctx); err != nil {
		return fmt.Errorf("database: read restored users snapshot: %w", err)
	}
	targetTables, err := remoteTableNames(ctx, target)
	if err != nil {
		return err
	}
	serverSourceTables, err := sqliteTableNames(ctx, server)
	if err != nil {
		return err
	}
	usersSourceTables, err := sqliteTableNames(ctx, users)
	if err != nil {
		return err
	}

	return WithTransactionOpts(ctx, target, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		if err := lockRemoteApplicationTables(ctx, tx, target, targetTables); err != nil {
			return err
		}
		hasData, err := applicationDataInTx(ctx, tx, target, targetTables)
		if err != nil {
			return err
		}
		if hasData {
			return ErrRemoteRestoreTargetNotEmpty
		}
		for _, group := range []struct {
			db           *sql.DB
			items        []string
			prefix       string
			sourceTables map[string]struct{}
		}{{server, serverTables, "srv", serverSourceTables}, {users, usersTables, "usr", usersSourceTables}} {
			for _, statement := range group.items {
				match := restoreTablePattern.FindStringSubmatch(statement)
				if len(match) != 2 {
					continue
				}
				logical := strings.ToLower(match[1])
				if group.prefix == "srv" && logical == "app_secrets" {
					continue
				}
				if _, ok := group.sourceTables[logical]; !ok {
					continue
				}
				destination := group.prefix + "_" + logical
				if _, ok := targetTables[destination]; !ok {
					continue
				}
				sourceColumns, err := tableColumns(ctx, group.db, DriverSQLite, logical)
				if err != nil {
					return fmt.Errorf("database: inspect restored table %s: %w", logical, err)
				}
				if len(sourceColumns) == 0 {
					continue
				}
				targetColumns, err := tableColumns(ctx, target, target.Driver(), destination)
				if err != nil {
					return fmt.Errorf("database: inspect remote table %s: %w", destination, err)
				}
				columns := matchingColumns(sourceColumns, targetColumns)
				if len(columns) == 0 {
					continue
				}
				if err := copyTableRows(ctx, group.db, tx, logical, destination, columns, target); err != nil {
					return err
				}
				if target.Driver() == DriverPostgres {
					quoted := `"` + destination + `"`
					if err := advancePostgresSequence(ctx, tx, destination, quoted); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}

func advancePostgresSequence(ctx context.Context, tx *sql.Tx, table, quotedTable string) error {
	var sequence sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT pg_get_serial_sequence($1, 'id')`, table).Scan(&sequence); err != nil {
		return fmt.Errorf("database: inspect sequence for %q: %w", table, err)
	}
	if !sequence.Valid {
		return nil
	}
	var maximum sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(id) FROM `+quotedTable).Scan(&maximum); err != nil {
		return fmt.Errorf("database: read maximum ID for %q: %w", table, err)
	}
	if !maximum.Valid {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `SELECT setval($1::regclass, $2, true)`, sequence.String, maximum.Int64); err != nil {
		return fmt.Errorf("database: advance sequence for %q: %w", table, err)
	}
	return nil
}

func sqliteTableNames(ctx context.Context, db *sql.DB) (map[string]struct{}, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	tables := make(map[string]struct{})
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		tables[name] = struct{}{}
	}
	return tables, rows.Err()
}

func lockRemoteApplicationTables(ctx context.Context, tx *sql.Tx, db *DB, tables map[string]struct{}) error {
	var names []string
	for table := range tables {
		if (strings.HasPrefix(table, "srv_") || strings.HasPrefix(table, "usr_")) && table != "srv_app_secrets" {
			names = append(names, table)
		}
	}
	sort.Strings(names)
	for _, table := range names {
		if err := lockRemoteTable(ctx, tx, db, table); err != nil {
			return err
		}
	}
	return nil
}

// LockRemoteAppSecrets serializes a conditional restore against concurrent
// writes to the shared app_secrets table.
func LockRemoteAppSecrets(ctx context.Context, tx *sql.Tx, db *DB) error {
	return lockRemoteTable(ctx, tx, db, "srv_app_secrets")
}

func lockRemoteTable(ctx context.Context, tx *sql.Tx, db *DB, table string) error {
	quoted := quoteTable(db, table)
	switch db.Driver() {
	case DriverPostgres:
		if _, err := tx.ExecContext(ctx, `LOCK TABLE `+quoted+` IN ACCESS EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("database: lock remote table %s for restore: %w", table, err)
		}
	case DriverMySQL:
		rows, err := tx.QueryContext(ctx, `SELECT 1 FROM `+quoted+` FOR UPDATE`)
		if err != nil {
			return fmt.Errorf("database: lock remote table %s for restore: %w", table, err)
		}
		for rows.Next() {
			var ignored int
			if err := rows.Scan(&ignored); err != nil {
				_ = rows.Close()
				return err
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
	case DriverMSSQL:
		rows, err := tx.QueryContext(ctx, `SELECT TOP 1 1 FROM `+quoted+` WITH (TABLOCKX, HOLDLOCK)`)
		if err != nil {
			return fmt.Errorf("database: lock remote table %s for restore: %w", table, err)
		}
		_ = rows.Close()
	case DriverLibSQL, DriverSQLite:
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoted+` WHERE 1 = 0`); err != nil {
			return fmt.Errorf("database: lock remote table %s for restore: %w", table, err)
		}
	default:
		return fmt.Errorf("database: unsupported remote driver %q", db.Driver())
	}
	return nil
}

func applicationDataInTx(ctx context.Context, tx *sql.Tx, db *DB, tables map[string]struct{}) (bool, error) {
	var names []string
	for table := range tables {
		if (strings.HasPrefix(table, "srv_") || strings.HasPrefix(table, "usr_")) && table != "srv_app_secrets" {
			names = append(names, table)
		}
	}
	sort.Strings(names)
	for _, table := range names {
		var found int
		if err := tx.QueryRowContext(ctx, firstRowQuery(db, table)).Scan(&found); err == nil {
			return true, nil
		} else if err != sql.ErrNoRows {
			return false, fmt.Errorf("database: inspect remote table %s during restore: %w", table, err)
		}
	}
	return false, nil
}

func remoteTableNames(ctx context.Context, db *DB) (map[string]struct{}, error) {
	query := ""
	switch db.Driver() {
	case DriverPostgres:
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`
	case DriverMySQL:
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'`
	case DriverMSSQL:
		query = `SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_TYPE = 'BASE TABLE'`
	case DriverLibSQL:
		query = `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`
	default:
		return nil, fmt.Errorf("database: unsupported remote driver %q", db.Driver())
	}
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("database: list remote tables: %w", err)
	}
	defer func() { _ = rows.Close() }()
	tables := make(map[string]struct{})
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		tables[name] = struct{}{}
	}
	return tables, rows.Err()
}

func quoteTable(db *DB, name string) string {
	switch db.Driver() {
	case DriverMySQL:
		return "`" + name + "`"
	case DriverMSSQL:
		return "[" + name + "]"
	default:
		return `"` + name + `"`
	}
}

func firstRowQuery(db *DB, table string) string {
	if db.Driver() == DriverMSSQL {
		return `SELECT TOP 1 1 FROM ` + quoteTable(db, table)
	}
	return `SELECT 1 FROM ` + quoteTable(db, table) + ` LIMIT 1`
}

func tableColumns(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, driver, table string) ([]string, error) {
	quotedTable := quoteTable(&DB{driver: driver}, table)
	query := `SELECT * FROM ` + quotedTable + ` LIMIT 0`
	if driver == DriverMSSQL {
		query = `SELECT TOP 0 * FROM ` + quotedTable
	}
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return rows.Columns()
}

func matchingColumns(source, target []string) []string {
	available := make(map[string]struct{}, len(target))
	for _, name := range target {
		available[name] = struct{}{}
	}
	var result []string
	for _, name := range source {
		if _, ok := available[name]; ok {
			result = append(result, name)
		}
	}
	return result
}

func copyTableRows(ctx context.Context, source *sql.DB, tx *sql.Tx, sourceTable, targetTable string, columns []string, target *DB) error {
	quotedColumns := make([]string, len(columns))
	for i, name := range columns {
		quotedColumns[i] = quoteTable(&DB{driver: target.Driver()}, name)
	}
	selectQuery := `SELECT ` + strings.Join(quotedColumns, ", ") + ` FROM ` + quoteTable(&DB{driver: DriverSQLite}, sourceTable)
	rows, err := source.QueryContext(ctx, selectQuery)
	if err != nil {
		return fmt.Errorf("database: read restored table %s: %w", sourceTable, err)
	}
	defer func() { _ = rows.Close() }()
	marks := strings.TrimSuffix(strings.Repeat("?,", len(columns)), ",")
	insert := `INSERT INTO ` + quoteTable(target, targetTable) + ` (` + strings.Join(quotedColumns, ", ") + `) VALUES (` + marks + `)`
	identityInsert := false
	if target.Driver() == DriverMSSQL && containsColumn(columns, "id") {
		var identity int
		if err := tx.QueryRowContext(ctx, `SELECT COLUMNPROPERTY(OBJECT_ID(?), ?, 'IsIdentity')`, targetTable, "id").Scan(&identity); err != nil {
			return fmt.Errorf("database: inspect identity column in %s: %w", targetTable, err)
		}
		identityInsert = identity == 1
		if identityInsert {
			if _, err := tx.ExecContext(ctx, `SET IDENTITY_INSERT `+quoteTable(target, targetTable)+` ON`); err != nil {
				return fmt.Errorf("database: enable identity restore for %s: %w", targetTable, err)
			}
			defer func() {
				_, _ = tx.ExecContext(context.Background(), `SET IDENTITY_INSERT `+quoteTable(target, targetTable)+` OFF`)
			}()
		}
	}
	for rows.Next() {
		values := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return fmt.Errorf("database: scan restored table %s: %w", sourceTable, err)
		}
		if _, err := tx.ExecContext(ctx, insert, values...); err != nil {
			if identityInsert {
				_, _ = tx.ExecContext(ctx, `SET IDENTITY_INSERT `+quoteTable(target, targetTable)+` OFF`)
			}
			return fmt.Errorf("database: seed remote table %s: %w", targetTable, err)
		}
	}
	if err := rows.Err(); err != nil {
		if identityInsert {
			_, _ = tx.ExecContext(ctx, `SET IDENTITY_INSERT `+quoteTable(target, targetTable)+` OFF`)
		}
		return fmt.Errorf("database: read restored table %s: %w", sourceTable, err)
	}
	if identityInsert {
		if _, err := tx.ExecContext(ctx, `SET IDENTITY_INSERT `+quoteTable(target, targetTable)+` OFF`); err != nil {
			return fmt.Errorf("database: disable identity restore for %s: %w", targetTable, err)
		}
	}
	return nil
}

func containsColumn(columns []string, wanted string) bool {
	for _, column := range columns {
		if strings.EqualFold(column, wanted) {
			return true
		}
	}
	return false
}
