package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// PrivacyExport builds the format-1 account export from the account profile,
// saved preferences, consent history, and rows reachable through owner/user
// foreign keys. Authentication material and audit/security records are omitted.
func (s *Store) PrivacyExport(ctx context.Context, userID int64) ([]byte, error) {
	if userID < 1 || !supportsPrivacyDatabase(s.db) {
		return nil, errors.New("store: privacy export requires a supported users database and account")
	}
	if err := validatePrivacyOwnershipRegistry(ctx, s); err != nil {
		return nil, err
	}
	profile, err := s.privacyProfile(ctx, userID)
	if err != nil {
		return nil, err
	}
	preferences, err := s.privacyPreferences(ctx, userID)
	if err != nil {
		return nil, err
	}
	consents, err := s.privacyRows(ctx, "user_consents", "user_id", []any{userID})
	if err != nil {
		return nil, err
	}
	resources, err := s.privacyOwnedRows(ctx, userID)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Format      int                         `json:"format"`
		Profile     map[string]any              `json:"profile"`
		Preferences map[string]any              `json:"preferences"`
		Consents    []map[string]any            `json:"consents"`
		Resources   map[string][]map[string]any `json:"resources"`
	}{Format: 1, Profile: profile, Preferences: preferences, Consents: consents, Resources: resources})
}

func (s *Store) privacyProfile(ctx context.Context, userID int64) (map[string]any, error) {
	rows, err := s.privacyRows(ctx, "users", "id", []any{userID})
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, ErrNotFound
	}
	profile := rows[0]
	for _, key := range []string{"id", "password_hash", "failed_logins", "locked_until", "password_changed_at", "must_change_pw", "last_login_at"} {
		delete(profile, key)
	}
	return profile, nil
}

func (s *Store) privacyPreferences(ctx context.Context, userID int64) (map[string]any, error) {
	preferences, err := s.Preferences(ctx, userID)
	if err != nil {
		return nil, err
	}
	notifications, err := s.UserNotificationPreferences(ctx, userID)
	if err != nil {
		return nil, err
	}
	result := map[string]any{
		"show_email": preferences.ShowEmail, "show_activity": preferences.ShowActivity,
		"show_orgs": preferences.ShowOrgs, "searchable": preferences.Searchable,
		"email_security": preferences.EmailSecurity, "email_org": preferences.EmailOrg,
		"email_product": preferences.EmailProduct, "theme": preferences.Theme,
		"font_size": preferences.FontSize, "reduce_motion": preferences.ReduceMotion,
		"date_format": preferences.DateFormat, "time_format": preferences.TimeFormat,
		"notifications": notifications,
	}
	if !preferences.UpdatedAt.IsZero() {
		result["updated_at"] = preferences.UpdatedAt.UTC().Format(time.RFC3339)
	}
	return result, nil
}

func (s *Store) privacyOwnedRows(ctx context.Context, userID int64) (map[string][]map[string]any, error) {
	tables, err := s.privacyTableNames(ctx)
	if err != nil {
		return nil, err
	}
	owned := map[string]map[string][]any{"users": {"id": {userID}}}
	resources := make(map[string][]map[string]any)
	processed := make(map[string]bool)
	for {
		progress := false
		for _, table := range tables {
			if processed[table] || skipPrivacyExportTable(table) {
				continue
			}
			foreignKeys, err := s.privacyForeignKeys(ctx, table)
			if err != nil {
				return nil, err
			}
			for _, fk := range foreignKeys {
				if fk.table == "users" {
					entry, ok := registeredPrivacyOwner(table, fk.from, fk.table, fk.to)
					if !ok || !entry.export {
						continue
					}
				}
				parentColumns := owned[fk.table][fk.to]
				if len(parentColumns) == 0 {
					continue
				}
				rows, err := s.privacyRows(ctx, table, fk.from, parentColumns)
				if err != nil {
					return nil, err
				}
				if len(rows) == 0 {
					continue
				}
				processed[table] = true
				progress = true
				resources[table] = rows
				primaryKeys, err := s.privacyPrimaryKeys(ctx, table)
				if err != nil {
					return nil, err
				}
				if owned[table] == nil {
					owned[table] = make(map[string][]any)
				}
				for _, row := range rows {
					for _, key := range primaryKeys {
						if value, ok := row[key]; ok {
							owned[table][key] = append(owned[table][key], value)
						}
					}
				}
				break
			}
		}
		if !progress {
			break
		}
	}
	delete(resources, "users")
	delete(resources, "user_preferences")
	delete(resources, "user_consents")
	return resources, nil
}

type privacyForeignKey struct {
	table string
	from  string
	to    string
}

func (s *Store) privacyTableNames(ctx context.Context) ([]string, error) {
	query := `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`
	if s.db.Driver() == database.DriverPostgres {
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' ORDER BY table_name`
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutBulk,
		query)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func (s *Store) privacyForeignKeys(ctx context.Context, table string) ([]privacyForeignKey, error) {
	if s.db.Driver() == database.DriverPostgres {
		query := `SELECT ccu.table_name, kcu.column_name, ccu.column_name
			FROM information_schema.table_constraints tc
			JOIN information_schema.key_column_usage kcu
			ON tc.constraint_name = kcu.constraint_name AND tc.constraint_schema = kcu.constraint_schema
			JOIN information_schema.constraint_column_usage ccu
			ON ccu.constraint_name = tc.constraint_name AND ccu.constraint_schema = tc.constraint_schema
			WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_schema = current_schema() AND tc.table_name = ?
			ORDER BY tc.constraint_name, kcu.ordinal_position`
		rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutBulk, query, table)
		if err != nil {
			return nil, err
		}
		defer cancel()
		defer func() { _ = rows.Close() }()
		var result []privacyForeignKey
		for rows.Next() {
			var fk privacyForeignKey
			if err := rows.Scan(&fk.table, &fk.from, &fk.to); err != nil {
				return nil, err
			}
			result = append(result, fk)
		}
		return result, rows.Err()
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutBulk, `PRAGMA foreign_key_list("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var result []privacyForeignKey
	for rows.Next() {
		var id, seq int
		var fk privacyForeignKey
		var onUpdate, onDelete, match string
		if err := rows.Scan(&id, &seq, &fk.table, &fk.from, &fk.to, &onUpdate, &onDelete, &match); err != nil {
			return nil, err
		}
		if fk.to == "" {
			keys, err := s.privacyPrimaryKeys(ctx, fk.table)
			if err != nil {
				return nil, err
			}
			if len(keys) == 1 {
				fk.to = keys[0]
			}
		}
		result = append(result, fk)
	}
	return result, rows.Err()
}

func (s *Store) privacyPrimaryKeys(ctx context.Context, table string) ([]string, error) {
	if s.db.Driver() == database.DriverPostgres {
		query := `SELECT kcu.column_name, kcu.ordinal_position
			FROM information_schema.table_constraints tc
			JOIN information_schema.key_column_usage kcu
			ON tc.constraint_name = kcu.constraint_name AND tc.constraint_schema = kcu.constraint_schema
			WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = current_schema() AND tc.table_name = ?
			ORDER BY kcu.ordinal_position`
		rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutBulk, query, table)
		if err != nil {
			return nil, err
		}
		defer cancel()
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
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutBulk, `PRAGMA table_info("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	type column struct {
		name  string
		order int
	}
	var columns []column
	for rows.Next() {
		var cid, primary int
		var name, kind string
		var notNull int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			return nil, err
		}
		if primary > 0 {
			columns = append(columns, column{name: name, order: primary})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(columns, func(i, j int) bool { return columns[i].order < columns[j].order })
	keys := make([]string, len(columns))
	for index, item := range columns {
		keys[index] = item.name
	}
	return keys, nil
}

func (s *Store) privacyRows(ctx context.Context, table, ownerColumn string, ownerValues []any) ([]map[string]any, error) {
	if len(ownerValues) == 0 {
		return nil, nil
	}
	columns, err := s.privacyColumns(ctx, table)
	if err != nil {
		return nil, err
	}
	selected := columns[:0]
	for _, column := range columns {
		if !sensitivePrivacyColumn(column) {
			selected = append(selected, column)
		}
	}
	if len(selected) == 0 {
		return nil, nil
	}
	quoted := make([]string, len(selected))
	for index, column := range selected {
		quoted[index] = quoteSQLiteIdentifier(column)
	}
	var result []map[string]any
	for start := 0; start < len(ownerValues); start += 500 {
		end := min(start+500, len(ownerValues))
		valueBatch := ownerValues[start:end]
		marks := strings.TrimSuffix(strings.Repeat("?,", len(valueBatch)), ",")
		query := fmt.Sprintf("SELECT %s FROM %s WHERE %s IN (%s)", strings.Join(quoted, ","), quoteSQLiteIdentifier(table), quoteSQLiteIdentifier(ownerColumn), marks)
		rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutBulk, query, valueBatch...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			values := make([]any, len(selected))
			destinations := make([]any, len(selected))
			for index := range values {
				destinations[index] = &values[index]
			}
			if err := rows.Scan(destinations...); err != nil {
				_ = rows.Close()
				cancel()
				return nil, err
			}
			row := make(map[string]any, len(selected))
			for index, column := range selected {
				row[column] = values[index]
			}
			result = append(result, row)
		}
		queryErr := rows.Err()
		closeErr := rows.Close()
		cancel()
		if queryErr != nil {
			return nil, queryErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}
	return result, nil
}

func (s *Store) privacyColumns(ctx context.Context, table string) ([]string, error) {
	if s.db.Driver() == database.DriverPostgres {
		query := `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? ORDER BY ordinal_position`
		rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutBulk, query, table)
		if err != nil {
			return nil, err
		}
		defer cancel()
		defer func() { _ = rows.Close() }()
		var columns []string
		for rows.Next() {
			var column string
			if err := rows.Scan(&column); err != nil {
				return nil, err
			}
			columns = append(columns, column)
		}
		return columns, rows.Err()
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutBulk, `PRAGMA table_info("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var result []string
	for rows.Next() {
		var cid, notNull, primary int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			return nil, err
		}
		result = append(result, name)
	}
	return result, rows.Err()
}

func skipPrivacyExportTable(table string) bool {
	lower := strings.ToLower(table)
	for _, fragment := range []string{"session", "token", "password", "passkey", "totp", "challenge", "recovery", "reauth", "audit", "report", "abuse", "privacy_request", "login", "verification", "captcha"} {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	return false
}

func sensitivePrivacyColumn(column string) bool {
	lower := strings.ToLower(column)
	for _, fragment := range []string{"password", "_hash", "secret", "encrypted", "token", "credential", "recovery", "challenge", "session", "private_key", "verification_token"} {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	return false
}

func quoteSQLiteIdentifier(identifier string) string {
	return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
}
