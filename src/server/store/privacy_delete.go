package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// CompletePrivacyDeletion removes the account's declared user-owned rows and
// completes its request in one transaction. The server audit database is not
// involved and its append-only chain is never rewritten.
func (s *Store) CompletePrivacyDeletion(ctx context.Context, id, worker string, at time.Time) error {
	if id == "" || worker == "" || !supportsPrivacyDatabase(s.db) {
		return errors.New("store: invalid privacy deletion")
	}
	if err := validatePrivacyOwnershipRegistry(ctx, s); err != nil {
		return err
	}
	at = at.UTC().Truncate(time.Second)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	request, err := privacyRequestByID(ctx, tx, id)
	if err != nil || request.Kind != "delete" || request.Status != "processing" || request.ClaimedBy != worker || request.UserID < 1 {
		return ErrNotFound
	}
	var owned int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM organizations WHERE owner_id = ? AND personal = 0`, request.UserID).Scan(&owned); err != nil {
		return err
	}
	if owned > 0 {
		return errors.New("store: organization ownership changed during deletion cooling-off period")
	}
	for _, statement := range []string{
		`DELETE FROM tokens WHERE owner_type = 'org' AND owner_id IN (SELECT id FROM organizations WHERE owner_id = ? AND personal = 1)`,
		`DELETE FROM api_tokens WHERE owner_type = 'org' AND owner_id IN (SELECT id FROM organizations WHERE owner_id = ? AND personal = 1)`,
	} {
		if _, err := tx.ExecContext(ctx, statement, request.UserID); err != nil {
			return err
		}
	}
	if err := deletePrivacyOwnedRows(ctx, tx, s.db.Driver(), request.UserID); err != nil {
		return err
	}
	if s.serverDB != nil {
		for _, entry := range privacyOwnershipRegistry {
			if entry.cleanup == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_cleanup_outbox
				(request_id, action, owner_id, status, attempts, available_at, created_at, updated_at)
				VALUES (?, ?, ?, 'queued', 0, ?, ?, ?) ON CONFLICT(request_id, action) DO NOTHING`,
				id, entry.cleanup, privacyCleanupOwnerID(request.UserID), at.Unix(), at.Unix(), at.Unix()); err != nil {
				return err
			}
		}
	}
	for _, statement := range []string{
		`DELETE FROM tokens WHERE owner_type = 'user' AND owner_id = ?`,
		`DELETE FROM api_tokens WHERE owner_type = 'user' AND owner_id = ?`,
		`DELETE FROM webauthn_challenges WHERE user_type = 'user' AND user_id = ?`,
		`DELETE FROM reauth_proofs WHERE user_id = ?`,
		`DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ?`,
		`DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, statement, request.UserID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET user_id = NULL WHERE user_id = ?`, request.UserID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM privacy_subjects WHERE user_id = ?`, request.UserID); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, request.UserID)
	if err := affected(result, err); err != nil {
		return err
	}
	var pending int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_cleanup_outbox WHERE request_id = ? AND status <> 'completed'`, id).Scan(&pending); err != nil {
		return err
	}
	if pending > 0 {
		result, err = tx.ExecContext(ctx, `UPDATE privacy_requests SET updated_at = ?, claimed_at = NULL, claimed_by = ''
			WHERE id = ? AND kind = 'delete' AND status = 'processing' AND claimed_by = ?`, at.Unix(), id, worker)
	} else {
		result, err = tx.ExecContext(ctx, `UPDATE privacy_requests SET status = 'completed', updated_at = ?, finished_at = ?,
			status_expires_at = ?, active_key = subject_ref || ':' || kind || ':' || id,
			claimed_at = NULL, claimed_by = NULL
			WHERE id = ? AND kind = 'delete' AND status = 'processing' AND claimed_by = ?`,
			at.Unix(), at.Unix(), at.Add(30*24*time.Hour).Unix(), id, worker)
	}
	if err := affected(result, err); err != nil {
		return err
	}
	return tx.Commit()
}

type deletionFK struct {
	table       string
	from        string
	to          string
	filter      string
	filterValue string
}

func deletePrivacyOwnedRows(ctx context.Context, tx *sql.Tx, driver string, userID int64) error {
	tableQuery := `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`
	if driver == database.DriverPostgres {
		tableQuery = `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' ORDER BY table_name`
	}
	rows, err := tx.QueryContext(ctx, tableQuery)
	if err != nil {
		return err
	}
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			_ = rows.Close()
			return err
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	owned := map[string]map[string][]any{"users": {"id": {userID}}}
	ownedRows := map[string][][]any{"users": {{userID}}}
	ownedTable := []string{"users"}
	seen := map[string]map[string]map[string]bool{"users": {"id": {fmt.Sprint(userID): true}}}
	foreignKeys := make(map[string][]deletionFK, len(tables))
	primaryKeys := make(map[string][]string, len(tables))
	for _, table := range tables {
		keys, err := privacyDeletePrimaryKeys(ctx, tx, driver, table)
		if err != nil {
			return err
		}
		primaryKeys[table] = keys
		fks, err := privacyDeleteForeignKeys(ctx, tx, driver, table)
		if err != nil {
			return err
		}
		for _, entry := range privacyOwnershipRegistry {
			if entry.table != table {
				continue
			}
			found := false
			for i := range fks {
				if fks[i].table == entry.parentTable && fks[i].from == entry.column && fks[i].to == entry.parentKey {
					fks[i].filter = entry.filter
					fks[i].filterValue = entry.filterValue
					found = true
				}
			}
			if !found {
				fks = append(fks, deletionFK{table: entry.parentTable, from: entry.column, to: entry.parentKey, filter: entry.filter, filterValue: entry.filterValue})
			}
		}
		if len(keys) == 0 && len(fks) > 0 {
			return fmt.Errorf("store: owned-capable table %s has no primary key", table)
		}
		foreignKeys[table] = fks
	}
	for {
		progress := false
		for _, table := range tables {
			if table == "privacy_requests" || len(primaryKeys[table]) == 0 {
				continue
			}
			for _, fk := range foreignKeys[table] {
				if fk.table == "users" {
					if _, ok := registeredPrivacyOwner(table, fk.from, fk.table, fk.to); !ok {
						continue
					}
				}
				parentValues := owned[fk.table][fk.to]
				if len(parentValues) == 0 {
					continue
				}
				values, err := selectOwnedColumn(ctx, tx, table, fk.from, fk.filter, fk.filterValue, primaryKeys[table], parentValues)
				if err != nil {
					return err
				}
				if len(values) == 0 {
					continue
				}
				if owned[table] == nil {
					owned[table] = make(map[string][]any)
					seen[table] = map[string]map[string]bool{"__rows": {}}
					ownedTable = append(ownedTable, table)
				}
				for _, record := range values {
					parts := make([]string, len(record))
					for i, value := range record {
						parts[i] = fmt.Sprintf("%T:%v", value, value)
					}
					marker := strings.Join(parts, "|")
					if seen[table]["__rows"][marker] {
						continue
					}
					seen[table]["__rows"][marker] = true
					ownedRows[table] = append(ownedRows[table], record)
					for i, key := range primaryKeys[table] {
						owned[table][key] = append(owned[table][key], record[i])
					}
					progress = true
				}
			}
		}
		if !progress {
			break
		}
	}
	for _, table := range deletionTableOrder(ownedTable, foreignKeys) {
		if err := deleteOwnedTableRows(ctx, tx, table, primaryKeys[table], ownedRows[table]); err != nil {
			return err
		}
	}
	return nil
}

func deletionTableOrder(ownedTables []string, foreignKeys map[string][]deletionFK) []string {
	owned := make(map[string]bool, len(ownedTables))
	for _, table := range ownedTables {
		owned[table] = true
	}
	visited := make(map[string]bool, len(ownedTables))
	var ordered []string
	var visit func(string)
	visit = func(parent string) {
		if visited[parent] {
			return
		}
		visited[parent] = true
		for child, fks := range foreignKeys {
			if !owned[child] || child == parent {
				continue
			}
			for _, fk := range fks {
				if fk.table == parent {
					visit(child)
					break
				}
			}
		}
		if parent != "users" {
			ordered = append(ordered, parent)
		}
	}
	for _, table := range ownedTables {
		visit(table)
	}
	return ordered
}

func privacyDeletePrimaryKeys(ctx context.Context, tx *sql.Tx, driver, table string) ([]string, error) {
	query := `PRAGMA table_info("` + strings.ReplaceAll(table, `"`, `""`) + `")`
	if driver == database.DriverPostgres {
		query = `SELECT kcu.column_name, kcu.ordinal_position
			FROM information_schema.table_constraints tc
			JOIN information_schema.key_column_usage kcu
			ON tc.constraint_name = kcu.constraint_name AND tc.constraint_schema = kcu.constraint_schema
			WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = current_schema() AND tc.table_name = ?
			ORDER BY kcu.ordinal_position`
		rows, err := tx.QueryContext(ctx, query, table)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		var keys []string
		for rows.Next() {
			var key string
			var position int
			if err := rows.Scan(&key, &position); err != nil {
				return nil, err
			}
			keys = append(keys, key)
		}
		return keys, rows.Err()
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	type column struct {
		name  string
		order int
	}
	var columns []column
	for rows.Next() {
		var cid, notNull, order int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &order); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if order > 0 {
			columns = append(columns, column{name, order})
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	sort.Slice(columns, func(i, j int) bool { return columns[i].order < columns[j].order })
	keys := make([]string, len(columns))
	for i := range columns {
		keys[i] = columns[i].name
	}
	return keys, nil
}

func privacyDeleteForeignKeys(ctx context.Context, tx *sql.Tx, driver, table string) ([]deletionFK, error) {
	query := `PRAGMA foreign_key_list("` + strings.ReplaceAll(table, `"`, `""`) + `")`
	if driver == database.DriverPostgres {
		query = `SELECT ccu.table_name, kcu.column_name, ccu.column_name
			FROM information_schema.table_constraints tc
			JOIN information_schema.key_column_usage kcu
			ON tc.constraint_name = kcu.constraint_name AND tc.constraint_schema = kcu.constraint_schema
			JOIN information_schema.constraint_column_usage ccu
			ON ccu.constraint_name = tc.constraint_name AND ccu.constraint_schema = tc.constraint_schema
			WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_schema = current_schema() AND tc.table_name = ?
			ORDER BY tc.constraint_name, kcu.ordinal_position`
		rows, err := tx.QueryContext(ctx, query, table)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		var result []deletionFK
		for rows.Next() {
			var fk deletionFK
			if err := rows.Scan(&fk.table, &fk.from, &fk.to); err != nil {
				return nil, err
			}
			result = append(result, fk)
		}
		return result, rows.Err()
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	var result []deletionFK
	for rows.Next() {
		var id, seq int
		var fk deletionFK
		var onUpdate, onDelete, match string
		if err := rows.Scan(&id, &seq, &fk.table, &fk.from, &fk.to, &onUpdate, &onDelete, &match); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if fk.to == "" {
			keys, err := privacyDeletePrimaryKeys(ctx, tx, driver, fk.table)
			if err != nil {
				_ = rows.Close()
				return nil, err
			}
			if len(keys) == 1 {
				fk.to = keys[0]
			}
		}
		if fk.to != "" {
			result = append(result, fk)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	return result, rows.Close()
}

func selectOwnedColumn(ctx context.Context, tx *sql.Tx, table, ownerColumn, filterColumn, filterValue string, keys []string, values []any) ([][]any, error) {
	if len(values) == 0 {
		return nil, nil
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("store: owned table %s has no primary key", table)
	}
	selectKeys := make([]string, len(keys))
	for i, key := range keys {
		selectKeys[i] = quoteSQLiteIdentifier(key)
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(values)), ",")
	query := `SELECT ` + strings.Join(selectKeys, ",") + ` FROM ` + quoteSQLiteIdentifier(table) + ` WHERE ` + quoteSQLiteIdentifier(ownerColumn) + ` IN (` + marks + ")"
	args := append([]any(nil), values...)
	if filterColumn != "" {
		query += ` AND ` + quoteSQLiteIdentifier(filterColumn) + ` = ?`
		args = append(args, filterValue)
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var result [][]any
	for rows.Next() {
		record := make([]any, len(keys))
		destinations := make([]any, len(keys))
		for i := range record {
			destinations[i] = &record[i]
		}
		if err := rows.Scan(destinations...); err != nil {
			_ = rows.Close()
			return nil, err
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	return result, rows.Close()
}

func deleteOwnedTableRows(ctx context.Context, tx *sql.Tx, table string, keys []string, records [][]any) error {
	if len(keys) == 0 {
		return fmt.Errorf("store: owned table %s has no primary key", table)
	}
	if len(records) == 0 {
		return nil
	}
	conditions := make([]string, len(records))
	var args []any
	for rowIndex, record := range records {
		if len(record) != len(keys) {
			return fmt.Errorf("store: invalid primary key for owned table %s", table)
		}
		parts := make([]string, len(keys))
		for i, key := range keys {
			parts[i] = quoteSQLiteIdentifier(key) + " = ?"
			args = append(args, record[i])
		}
		conditions[rowIndex] = "(" + strings.Join(parts, " AND ") + ")"
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM `+quoteSQLiteIdentifier(table)+` WHERE `+strings.Join(conditions, " AND "), args...)
	return err
}
