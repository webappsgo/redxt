package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"
)

// LayoutMigrationResult reports the legacy rows copied by an offline layout migration.
type LayoutMigrationResult struct {
	TablesCopied int
	RowsCopied   int64
}

// MigrateLegacyTableLayout copies data from the shipped schema layout into the
// canonical layout. Callers must stop every server using these databases first.
// The source tables are preserved so the copy can be verified or retried.
func MigrateLegacyTableLayout(ctx context.Context, serverDB, usersDB *DB) (LayoutMigrationResult, error) {
	if serverDB == nil || usersDB == nil {
		return LayoutMigrationResult{}, errors.New("database: layout migration requires server and users databases")
	}
	if serverDB.Driver() == DriverPostgres && usersDB.Driver() == DriverPostgres {
		return migratePostgresLegacyLayout(ctx, serverDB)
	}
	if !serverDB.IsSQLite() || !usersDB.IsSQLite() {
		return LayoutMigrationResult{}, errors.New("database: layout migration requires SQLite files or a shared PostgreSQL database")
	}
	if serverDB.Path() == "" || usersDB.Path() == "" || serverDB.Path() == usersDB.Path() {
		return LayoutMigrationResult{}, errors.New("database: layout migration requires separate SQLite database files")
	}
	if err := ensureAdminSessionSchema(ctx, serverDB); err != nil {
		return LayoutMigrationResult{}, err
	}
	return migrateSQLiteAdminSessions(ctx, serverDB, usersDB)
}

func migratePostgresLegacyLayout(ctx context.Context, db *DB) (LayoutMigrationResult, error) {
	ctx, cancel := withTimeout(ctx, TimeoutMigration)
	defer cancel()
	if err := ensurePostgresLayoutSchema(ctx, db); err != nil {
		return LayoutMigrationResult{}, err
	}
	mappings := legacyPostgresTableMappings()
	result := LayoutMigrationResult{}
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		for _, mapping := range mappings {
			copied, err := copyPostgresLegacyTable(ctx, tx, mapping.source, mapping.target)
			if err != nil {
				return err
			}
			if copied > 0 {
				result.TablesCopied++
				result.RowsCopied += copied
			}
		}
		return nil
	})
	if err != nil {
		return LayoutMigrationResult{}, err
	}
	return result, nil
}

func ensurePostgresLayoutSchema(ctx context.Context, db *DB) error {
	if err := ensureSchema(ctx, db, "server layout migration", createOnlyStatements(serverTables), serverUpdates); err != nil {
		return err
	}
	if err := ensureSchema(ctx, db, "users layout migration", createOnlyStatements(usersTables), usersUpdates); err != nil {
		return err
	}
	for _, ensure := range []func(context.Context, *DB) error{
		EnsureOrgBlocklistsSchema,
		ensureOrgDatasetsSchema,
		EnsureOrgPoliciesSchema,
		EnsureOrgDHCPSchema,
		EnsureOrgGitSyncSchema,
		ensureClusterStateSchema,
		ensureClusterConfigSchema,
		ensureClusterSecretsSchema,
	} {
		if err := ensure(ctx, db); err != nil {
			return fmt.Errorf("database: prepare canonical layout schema: %w", err)
		}
	}
	return nil
}

func createOnlyStatements(statements []string) []string {
	filtered := make([]string, 0, len(statements))
	for _, statement := range statements {
		if len(schemaTableNamePattern.FindStringSubmatch(statement)) > 0 || len(createIndexTablePattern.FindStringSubmatch(statement)) > 0 {
			filtered = append(filtered, statement)
		}
	}
	return filtered
}

type legacyTableMapping struct {
	source string
	target string
}

func legacyPostgresTableMappings() []legacyTableMapping {
	mappings := make([]legacyTableMapping, 0, len(serverTables)+len(usersTables))
	seen := make(map[string]struct{})
	appendTables := func(prefix string, statements []string) {
		for _, statement := range statements {
			match := schemaTableNamePattern.FindStringSubmatch(statement)
			if len(match) != 2 {
				continue
			}
			source := strings.ToLower(match[1])
			if strings.HasPrefix(source, "srv_") || strings.HasPrefix(source, "usr_") {
				continue
			}
			key := prefix + ":" + source
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			mappings = append(mappings, legacyTableMapping{source: source, target: prefix + "_" + source})
		}
	}
	appendTables("srv", serverTables)
	appendTables("usr", usersTables)
	appendTables("usr", orgDatasetTables)
	for _, table := range []legacyTableMapping{
		{source: "org_blocklists", target: "usr_org_blocklists"},
		{source: "org_dns_policies", target: "usr_org_dns_policies"},
		{source: "org_dhcp_scopes", target: "usr_org_dhcp_scopes"},
		{source: "org_dhcp_reservations", target: "usr_org_dhcp_reservations"},
		{source: "org_dhcp_leases", target: "usr_org_dhcp_leases"},
		{source: "org_boot_profiles", target: "usr_org_boot_profiles"},
		{source: "org_git_sync_settings", target: "usr_org_git_sync_settings"},
		{source: "config", target: "srv_config"},
		{source: "cluster_state", target: "srv_cluster_state"},
	} {
		key := table.target + ":" + table.source
		if _, exists := seen[key]; !exists {
			seen[key] = struct{}{}
			mappings = append(mappings, table)
		}
	}
	return mappings
}

func copyPostgresLegacyTable(ctx context.Context, tx *sql.Tx, source, target string) (int64, error) {
	if !safePostgresIdentifier(source) || !safePostgresIdentifier(target) {
		return 0, fmt.Errorf("database: unsafe table name in layout migration: %q to %q", source, target)
	}
	var sourceRegclass, targetRegclass sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass($1), to_regclass($2)`, source, target).Scan(&sourceRegclass, &targetRegclass); err != nil {
		return 0, fmt.Errorf("database: inspect layout migration tables %q and %q: %w", source, target, err)
	}
	if !sourceRegclass.Valid || source == target {
		return 0, nil
	}
	if !targetRegclass.Valid {
		return 0, fmt.Errorf("database: canonical table %q is missing for legacy table %q", target, source)
	}
	sourceColumns, err := postgresTableColumns(ctx, tx, source)
	if err != nil {
		return 0, fmt.Errorf("database: inspect legacy table %q: %w", source, err)
	}
	targetColumns, err := postgresTableColumns(ctx, tx, target)
	if err != nil {
		return 0, fmt.Errorf("database: inspect canonical table %q: %w", target, err)
	}
	columns := sharedColumns(sourceColumns, targetColumns)
	if len(columns) == 0 {
		return 0, fmt.Errorf("database: legacy table %q and canonical table %q have no shared columns", source, target)
	}
	quoted := quotePostgresColumns(columns)
	legacyName := quotePostgresIdentifier(source)
	canonicalName := quotePostgresIdentifier(target)
	var sourceCount int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+legacyName).Scan(&sourceCount); err != nil {
		return 0, fmt.Errorf("database: count legacy rows in %q: %w", source, err)
	}
	if sourceCount == 0 {
		return 0, nil
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO `+canonicalName+` (`+quoted+`) SELECT `+quoted+` FROM `+legacyName+` ON CONFLICT DO NOTHING`)
	if err != nil {
		return 0, fmt.Errorf("database: copy legacy table %q to %q: %w", source, target, err)
	}
	rowsCopied, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("database: count copied rows for %q: %w", source, err)
	}
	var missing bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT `+quoted+` FROM `+legacyName+` EXCEPT SELECT `+quoted+` FROM `+canonicalName+`)`).Scan(&missing); err != nil {
		return 0, fmt.Errorf("database: verify migrated table %q: %w", source, err)
	}
	if missing {
		return 0, fmt.Errorf("database: migrated table %q failed verification against %q", source, target)
	}
	if err := advancePostgresSequence(ctx, tx, target, canonicalName); err != nil {
		return 0, err
	}
	return rowsCopied, nil
}

var safePostgresIdentifierPattern = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

func safePostgresIdentifier(name string) bool {
	return safePostgresIdentifierPattern.MatchString(name)
}

func quotePostgresIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func quotePostgresColumns(columns []string) string {
	quoted := make([]string, len(columns))
	for i, column := range columns {
		quoted[i] = quotePostgresIdentifier(column)
	}
	return strings.Join(quoted, ", ")
}

func postgresTableColumns(ctx context.Context, tx *sql.Tx, table string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 ORDER BY ordinal_position`, table)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	columns := make([]string, 0)
	for rows.Next() {
		var column string
		if err := rows.Scan(&column); err != nil {
			return nil, err
		}
		if !safePostgresIdentifier(column) {
			return nil, fmt.Errorf("unsafe column name %q", column)
		}
		columns = append(columns, column)
	}
	return columns, rows.Err()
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

func ensureAdminSessionSchema(ctx context.Context, db *DB) error {
	statements := make([]string, 0, 2)
	for _, statement := range serverTables {
		if match := schemaTableNamePattern.FindStringSubmatch(statement); len(match) == 2 && strings.EqualFold(match[1], "admin_sessions") {
			statements = append(statements, statement)
			continue
		}
		if match := createIndexTablePattern.FindStringSubmatch(statement); len(match) == 3 && strings.EqualFold(match[2], "admin_sessions") {
			statements = append(statements, statement)
		}
	}
	if len(statements) == 0 {
		return errors.New("database: canonical admin session schema is missing")
	}
	return ensureSchema(ctx, db, "admin sessions", statements, nil)
}

func migrateSQLiteAdminSessions(ctx context.Context, serverDB, usersDB *DB) (LayoutMigrationResult, error) {
	ctx, cancel := withTimeout(ctx, TimeoutMigration)
	defer cancel()
	result := LayoutMigrationResult{}
	exists, err := sqliteTableExists(ctx, usersDB, "admin_sessions")
	if err != nil {
		return result, fmt.Errorf("database: inspect legacy admin sessions: %w", err)
	}
	if !exists {
		return result, nil
	}
	sourceColumns, err := sqliteTableColumns(ctx, usersDB, "admin_sessions")
	if err != nil {
		return result, fmt.Errorf("database: read legacy admin session columns: %w", err)
	}
	targetColumns, err := sqliteTableColumns(ctx, serverDB, "admin_sessions")
	if err != nil {
		return result, fmt.Errorf("database: read canonical admin session columns: %w", err)
	}
	columns := sharedColumns(sourceColumns, targetColumns)
	if !containsFold(columns, "session_hash") {
		return result, errors.New("database: legacy admin sessions do not contain session_hash")
	}
	quotedColumns := quoteSQLiteColumns(columns)
	rows, cancelRows, err := QueryContext(ctx, usersDB, TimeoutMigration,
		`SELECT `+quotedColumns+` FROM admin_sessions ORDER BY session_hash`)
	if err != nil {
		return result, fmt.Errorf("database: read legacy admin sessions: %w", err)
	}
	defer cancelRows()
	defer func() { _ = rows.Close() }()
	tx, err := serverDB.BeginTx(ctx, nil)
	if err != nil {
		return result, fmt.Errorf("database: begin admin session copy: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	pl := strings.TrimRight(strings.Repeat("?,", len(columns)), ",")
	insert := `INSERT OR IGNORE INTO admin_sessions (` + quotedColumns + `) VALUES (` + pl + `)`
	lookup := `SELECT ` + quotedColumns + ` FROM admin_sessions WHERE session_hash = ?`
	for rows.Next() {
		values := make([]any, len(columns))
		dest := make([]any, len(values))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return result, fmt.Errorf("database: scan legacy admin session: %w", err)
		}
		insertResult, err := tx.ExecContext(ctx, insert, values...)
		if err != nil {
			return result, fmt.Errorf("database: copy legacy admin session: %w", err)
		}
		inserted, err := insertResult.RowsAffected()
		if err != nil {
			return result, fmt.Errorf("database: count copied admin session: %w", err)
		}
		var hash string
		for i, name := range columns {
			if strings.EqualFold(name, "session_hash") {
				hash, _ = values[i].(string)
				break
			}
		}
		if hash == "" {
			return result, errors.New("database: legacy admin session has an empty session_hash")
		}
		copied := make([]any, len(columns))
		copiedDest := make([]any, len(copied))
		for i := range copied {
			copiedDest[i] = &copied[i]
		}
		if err := tx.QueryRowContext(ctx, lookup, hash).Scan(copiedDest...); err != nil {
			return result, fmt.Errorf("database: verify copied admin session: %w", err)
		}
		for i := range values {
			if !reflect.DeepEqual(normalizeSQLiteValue(values[i]), normalizeSQLiteValue(copied[i])) {
				return result, fmt.Errorf("database: copied admin session %q failed verification", hash)
			}
		}
		result.RowsCopied += inserted
	}
	if err := rows.Err(); err != nil {
		return result, fmt.Errorf("database: iterate legacy admin sessions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return result, fmt.Errorf("database: commit admin session copy: %w", err)
	}
	committed = true
	// SQLite's INSERT OR IGNORE result is checked per row so conflicting data
	// can never be overwritten. Count only rows newly inserted, not rows that
	// were already present and verified during a repeat run.
	if result.RowsCopied > 0 {
		result.TablesCopied = 1
	}
	return result, nil
}

func sqliteTableExists(ctx context.Context, db *DB, name string) (bool, error) {
	var count int
	err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&count)
	}, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name)
	return count > 0, err
}

func sqliteTableColumns(ctx context.Context, db *DB, table string) ([]string, error) {
	if table != "admin_sessions" {
		return nil, fmt.Errorf("database: unsupported migration table %q", table)
	}
	rows, cancel, err := QueryContext(ctx, db, TimeoutSimple, `PRAGMA table_info(admin_sessions)`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	columns := make([]string, 0)
	for rows.Next() {
		var index, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&index, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	return columns, rows.Err()
}

func sharedColumns(source, target []string) []string {
	targetSet := make(map[string]struct{}, len(target))
	for _, name := range target {
		targetSet[strings.ToLower(name)] = struct{}{}
	}
	shared := make([]string, 0, len(source))
	for _, name := range source {
		if _, ok := targetSet[strings.ToLower(name)]; ok {
			shared = append(shared, name)
		}
	}
	return shared
}

func containsFold(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(value, wanted) {
			return true
		}
	}
	return false
}

func quoteSQLiteColumns(columns []string) string {
	quoted := make([]string, len(columns))
	for i, column := range columns {
		quoted[i] = `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
	}
	return strings.Join(quoted, ", ")
}

func normalizeSQLiteValue(value any) any {
	switch typed := value.(type) {
	case time.Time:
		return FormatTime(typed.UTC())
	case []byte:
		return string(typed)
	default:
		return value
	}
}
