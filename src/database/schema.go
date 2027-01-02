package database

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/go-sql-driver/mysql"
)

var (
	schemaTableDDLName             = regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_][a-z0-9_]*)`)
	schemaIndexDDL                 = regexp.MustCompile(`(?i)\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+[a-z_][a-z0-9_]*\s+ON\s+([a-z_][a-z0-9_]*)\s*\(([^)]*)\)`)
	schemaUniqueDDL                = regexp.MustCompile(`(?i)\b(?:UNIQUE|PRIMARY\s+KEY)\s*\(([^)]*)\)`)
	schemaTextColumn               = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s+TEXT\b`)
	schemaTextColumnKey            = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s+TEXT\b[^,)]*\b(?:PRIMARY\s+KEY|UNIQUE)\b`)
	schemaGeneratedID              = regexp.MustCompile(`(?im)^([ \t]*id[ \t]+)INTEGER[ \t]+PRIMARY[ \t]+KEY(?:[ \t]+AUTOINCREMENT)?([ \t]*(?:,|$))`)
	schemaIntegerType              = regexp.MustCompile(`(?i)\bINTEGER\b`)
	schemaBlobType                 = regexp.MustCompile(`(?i)\bBLOB\b`)
	schemaTimestamp                = regexp.MustCompile(`(?i)\bTIMESTAMP\b`)
	schemaMySQLTimestampDefault    = regexp.MustCompile(`(?i)\bDEFAULT\s+CURRENT_TIMESTAMP(?:\(\s*\d*\s*\))?`)
	schemaMySQLNullableUniqueIndex = regexp.MustCompile(`(?is)^\s*(CREATE\s+UNIQUE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+)([a-z_][a-z0-9_]*)\s+ON\s+([a-z_][a-z0-9_]*)\s*\(([^)]*)\)\s+WHERE\s+([a-z_][a-z0-9_]*)\s+IS\s+NOT\s+NULL\s*$`)
	schemaEpochDefault             = regexp.MustCompile(`(?i)strftime\(\s*'%s'\s*,\s*'now'\s*\)`)
	schemaMySQLIndex               = regexp.MustCompile(`(?i)\bCREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\b`)
	schemaMSSQLTable               = regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)`)
	schemaMSSQLIndex               = regexp.MustCompile(`(?i)\bCREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s+ON\s+([a-z_][a-z0-9_]*)`)
	schemaMSSQLKeyDef              = regexp.MustCompile(`(?im)(^|[,(])([ \t]*)(key|groups)([ \t]+)`)
	schemaMSSQLKeyRef              = regexp.MustCompile(`(?i)([,(][ \t]*)(key|groups)([ \t]*)([,)]|$)`)
	schemaMySQLTextDefault         = regexp.MustCompile(`(?i)\bDEFAULT\s+('(?:[^']|'')*')`)
)

// EnsureServerSchema creates every current server.db table and index.
//
// It implements the PART 10 self-creating schema: safe to run on every start,
// safe to run concurrently from several cluster nodes, and never destructive.
// Nothing here drops a table, drops a column, or deletes a row.
func EnsureServerSchema(ctx context.Context, db *DB) error {
	if err := ensureSchema(ctx, db, "server", serverTables); err != nil {
		return err
	}
	if err := ensureClusterStateSchema(ctx, db); err != nil {
		return fmt.Errorf("database: create cluster state schema: %w", err)
	}
	if err := ensureClusterConfigSchema(ctx, db); err != nil {
		return err
	}
	return ensureClusterSecretsSchema(ctx, db)
}

// EnsureUsersSchema creates every current users.db table and index.
//
// It is idempotent and safe to run from every node on every start.
func EnsureUsersSchema(ctx context.Context, db *DB) error {
	if err := ensureSchema(ctx, db, "users", usersTables); err != nil {
		return err
	}
	if err := EnsureOrgBlocklistsSchema(ctx, db); err != nil {
		return err
	}
	if err := ensureOrgDatasetsSchema(ctx, db); err != nil {
		return err
	}
	if err := EnsureOrgPoliciesSchema(ctx, db); err != nil {
		return err
	}
	if err := EnsureOrgDHCPSchema(ctx, db); err != nil {
		return err
	}
	if err := EnsureOrgBootSchema(ctx, db); err != nil {
		return err
	}
	if err := EnsureOrgGitSyncSchema(ctx, db); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO admin_setup_state (id, setup_complete)
		SELECT 1, CASE WHEN EXISTS (SELECT 1 FROM admins) THEN 1 ELSE 0 END
		WHERE NOT EXISTS (SELECT 1 FROM admin_setup_state WHERE id = 1)`); err != nil {
		return fmt.Errorf("database: initialize admin setup state: %w", err)
	}
	return nil
}

// ResetApplicationSchema drops current application tables in reverse
// declaration order so child tables disappear before the tables they reference.
func ResetApplicationSchema(ctx context.Context, db *DB) error {
	if db == nil {
		return fmt.Errorf("database: reset requires a database")
	}
	declarations, err := applicationSchemaDeclarations(db.Name())
	if err != nil {
		return err
	}
	ctx, cancel := withTimeout(ctx, TimeoutSchema)
	defer cancel()
	seen := make(map[string]struct{})
	var tables []string
	for _, declaration := range declarations {
		match := schemaTableNamePattern.FindStringSubmatch(declaration)
		if len(match) != 2 {
			continue
		}
		name := strings.ToLower(match[1])
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		tables = append(tables, name)
	}
	for index := len(tables) - 1; index >= 0; index-- {
		name := ResetTableName(db, tables[index])
		if _, err := db.ExecContext(ctx, "DROP TABLE IF EXISTS "+name); err != nil {
			return fmt.Errorf("database: reset table %s: %w", name, err)
		}
	}
	return nil
}

// ResetTableName returns the physical table name used by reset record queries.
func ResetTableName(db *DB, logical string) string {
	name := TableName(db, logical)
	if db.Driver() == DriverMSSQL {
		return "dbo." + name
	}
	return name
}

// ResetStateKeyColumn quotes the state key column for engines where KEY is reserved.
func ResetStateKeyColumn(db *DB) string {
	switch db.Driver() {
	case DriverMySQL:
		return "\x60key\x60"
	case DriverMSSQL:
		return "[key]"
	default:
		return "key"
	}
}

func applicationSchemaDeclarations(store string) ([]string, error) {
	switch store {
	case "server":
		return slices.Concat(serverTables, []string{
			"CREATE TABLE IF NOT EXISTS srv_cluster_state (key TEXT NOT NULL)",
			"CREATE TABLE IF NOT EXISTS srv_config (key TEXT NOT NULL)",
			"CREATE TABLE IF NOT EXISTS srv_config_meta (id INTEGER PRIMARY KEY)",
			"CREATE TABLE IF NOT EXISTS srv_secrets (key TEXT PRIMARY KEY)",
			"CREATE TABLE IF NOT EXISTS srv_secrets_meta (id INTEGER PRIMARY KEY)",
			"CREATE TABLE IF NOT EXISTS srv_secret_revisions (key TEXT PRIMARY KEY)",
		}), nil
	case "users":
		return slices.Concat(usersTables, orgDatasetTables, orgBlocklistTables, orgBootTables, orgDHCPTables, orgGitSyncTables, orgPoliciesTables), nil
	default:
		return nil, fmt.Errorf("database: reset does not support store %q", store)
	}
}

func applicationSchemaTableNames(store string) (map[string]struct{}, error) {
	declarations, err := applicationSchemaDeclarations(store)
	if err != nil {
		return nil, err
	}
	names := make(map[string]struct{})
	for _, declaration := range declarations {
		match := schemaTableNamePattern.FindStringSubmatch(declaration)
		if len(match) == 2 {
			names[strings.ToLower(match[1])] = struct{}{}
		}
	}
	return names, nil
}

// ensureSchema creates the current PART 10 schema in one database.
//
// Creation runs in a transaction, so failed startup leaves no partial schema.
// CREATE ... IF NOT EXISTS makes a concurrent node's run idempotent. The run
// is bounded by TimeoutSchema when the caller's context has no deadline.
func ensureSchema(ctx context.Context, db *DB, name string, tables []string) error {
	ctx, cancel := withTimeout(ctx, TimeoutSchema)
	defer cancel()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: %s schema: begin: %w", name, err)
	}
	for _, stmt := range tables {
		mysqlIndex := db.Driver() == DriverMySQL && schemaMySQLIndex.MatchString(stmt)
		stmt = schemaStatementForDriver(db.Driver(), stmt, schemaIndexedColumns(tables))
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			var mysqlErr *mysql.MySQLError
			if mysqlIndex && errors.As(err, &mysqlErr) && mysqlErr.Number == 1061 {
				continue
			}
			_ = tx.Rollback()
			return fmt.Errorf("database: %s schema: statement %q: %w", name, stmt, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("database: %s schema: commit: %w", name, err)
	}

	return nil
}

func schemaIndexedColumns(statements []string) map[string]map[string]struct{} {
	indexed := make(map[string]map[string]struct{})
	add := func(table, columns string) {
		table = strings.ToLower(strings.TrimSpace(table))
		if indexed[table] == nil {
			indexed[table] = make(map[string]struct{})
		}
		for _, column := range strings.Split(columns, ",") {
			column = strings.ToLower(strings.Trim(strings.TrimSpace(column), "[]`\""))
			if column != "" {
				indexed[table][column] = struct{}{}
			}
		}
	}
	for _, statement := range statements {
		if match := schemaIndexDDL.FindStringSubmatch(statement); len(match) == 3 {
			add(match[1], match[2])
		}
		if match := schemaTableDDLName.FindStringSubmatch(statement); len(match) == 2 {
			for _, unique := range schemaUniqueDDL.FindAllStringSubmatch(statement, -1) {
				add(match[1], unique[1])
			}
			for _, column := range schemaTextColumnKey.FindAllStringSubmatch(statement, -1) {
				add(match[1], column[1])
			}
		}
	}
	return indexed
}

func schemaStatementForDriver(driver, statement string, indexed map[string]map[string]struct{}) string {
	if driver == DriverSQLite || driver == DriverLibSQL {
		return statement
	}
	statement = rewriteSharedTableNames(statement)
	if driver == DriverPostgres {
		return postgresSchemaStatement(statement)
	}
	if driver != DriverMySQL && driver != DriverMSSQL {
		return statement
	}
	table := ""
	if match := schemaTableDDLName.FindStringSubmatch(statement); len(match) == 2 {
		table = strings.ToLower(match[1])
	}
	isIndexed := func(column string) bool {
		column = strings.ToLower(column)
		if _, ok := indexed[table][column]; ok {
			return true
		}
		for _, prefix := range []string{"srv_", "usr_"} {
			if strings.HasPrefix(table, prefix) {
				_, ok := indexed[strings.TrimPrefix(table, prefix)][column]
				return ok
			}
		}
		return false
	}
	statement = schemaGeneratedID.ReplaceAllStringFunc(statement, func(definition string) string {
		if strings.Contains(strings.ToUpper(definition), "CHECK") || strings.Contains(strings.ToUpper(definition), "REFERENCES") {
			return definition
		}
		if driver == DriverMySQL {
			return schemaGeneratedID.ReplaceAllString(definition, "${1}BIGINT AUTO_INCREMENT PRIMARY KEY${2}")
		}
		return schemaGeneratedID.ReplaceAllString(definition, "${1}BIGINT IDENTITY(1,1) PRIMARY KEY${2}")
	})
	statement = schemaIntegerType.ReplaceAllString(statement, "BIGINT")
	statement = schemaBlobType.ReplaceAllString(statement, map[bool]string{true: "LONGBLOB", false: "VARBINARY(MAX)"}[driver == DriverMySQL])
	statement = schemaTimestamp.ReplaceAllString(statement, map[bool]string{true: "DATETIME(6)", false: "DATETIME2(6)"}[driver == DriverMySQL])
	if driver == DriverMySQL {
		statement = schemaMySQLTimestampDefault.ReplaceAllStringFunc(statement, func(defaultValue string) string {
			if strings.Contains(defaultValue, "(") {
				return defaultValue
			}
			return defaultValue + "(6)"
		})
		statement = schemaMySQLNullableUniqueIndex.ReplaceAllStringFunc(statement, func(index string) string {
			parts := schemaMySQLNullableUniqueIndex.FindStringSubmatch(index)
			if len(parts) != 6 {
				return index
			}
			conditionColumn := strings.ToLower(parts[5])
			for _, column := range strings.Split(parts[4], ",") {
				column = strings.ToLower(strings.Trim(strings.TrimSpace(column), "[]`\""))
				if column == conditionColumn {
					return parts[1] + parts[2] + " ON " + parts[3] + " (" + parts[4] + ")"
				}
			}
			return index
		})
		statement = schemaEpochDefault.ReplaceAllString(statement, "UNIX_TIMESTAMP()")
		statement = schemaTextColumn.ReplaceAllStringFunc(statement, func(column string) string {
			parts := schemaTextColumn.FindStringSubmatch(column)
			if isIndexed(parts[1]) {
				return parts[1] + " VARCHAR(255)"
			}
			return parts[1] + " LONGTEXT"
		})
		statement = schemaMySQLTextDefault.ReplaceAllString(statement, "DEFAULT ($1)")
		statement = schemaMSSQLKeyDef.ReplaceAllString(statement, "${1}${2}\x60${3}\x60${4}")
		statement = schemaMSSQLKeyRef.ReplaceAllString(statement, "${1}\x60${2}\x60${3}${4}")
		statement = schemaMySQLIndex.ReplaceAllString(statement, "CREATE ${1}INDEX")
		return statement
	}
	statement = schemaEpochDefault.ReplaceAllString(statement, "DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())")
	statement = schemaTextColumn.ReplaceAllStringFunc(statement, func(column string) string {
		parts := schemaTextColumn.FindStringSubmatch(column)
		if isIndexed(parts[1]) {
			return parts[1] + " NVARCHAR(255)"
		}
		return parts[1] + " NVARCHAR(MAX)"
	})
	statement = schemaMSSQLKeyDef.ReplaceAllString(statement, "${1}${2}[${3}]${4}")
	statement = schemaMSSQLKeyRef.ReplaceAllString(statement, "${1}[${2}]${3}${4}")
	if match := schemaMSSQLTable.FindStringSubmatch(statement); len(match) == 2 {
		physical := match[1]
		statement = schemaMSSQLTable.ReplaceAllString(statement, "CREATE TABLE dbo.${1}")
		statement = "IF OBJECT_ID(N'dbo." + physical + "', N'U') IS NULL " + statement
	}
	if match := schemaMSSQLIndex.FindStringSubmatch(statement); len(match) == 4 {
		indexName, tableName := match[2], match[3]
		statement = schemaMSSQLIndex.ReplaceAllString(statement, "CREATE ${1}INDEX ${2} ON dbo.${3}")
		statement = "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name=N'" + indexName + "' AND object_id=OBJECT_ID(N'dbo." + tableName + "')) " + statement
	}
	return statement
}
