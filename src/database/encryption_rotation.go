package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const encryptionRotationBatchSize = 100

// ReencryptValue opens one ciphertext and returns a replacement encrypted
// with the current key. changed is false when the value already uses it.
type ReencryptValue func(string) (replacement string, changed bool, err error)

// EncryptionRotationResult counts ciphertext rows moved to the active key.
type EncryptionRotationResult struct {
	RowsReencrypted int64
}

type encryptedColumn struct {
	databaseName  string
	table         string
	keyColumn     string
	valueColumn   string
	versionColumn string
	marker        string
	filterColumn  string
	filterValue   string
}

var encryptedColumns = []encryptedColumn{
	{databaseName: "users", table: "admin_passkey_challenges", keyColumn: "admin_id", valueColumn: "challenge_id_encrypted"},
	{databaseName: "server", table: "notification_channels", keyColumn: "id", valueColumn: "credentials"},
	{databaseName: "server", table: "security_reports", keyColumn: "tracking_id", valueColumn: "body_enc", filterColumn: "body_alg", filterValue: "aes-256-gcm"},
	{databaseName: "server", table: "security_reports", keyColumn: "tracking_id", valueColumn: "contact_enc"},
	{databaseName: "users", table: "passkey_challenges", keyColumn: "user_id", valueColumn: "challenge_id_encrypted"},
	{databaseName: "users", table: "totp_secrets", keyColumn: "id", valueColumn: "secret", marker: "enc:"},
	{databaseName: "users", table: "zones", keyColumn: "id", valueColumn: "verification_token_encrypted"},
	{databaseName: "users", table: "dnssec_keys", keyColumn: "id", valueColumn: "private_key_encrypted", versionColumn: "key_version"},
	{databaseName: "users", table: "tsig_keys", keyColumn: "id", valueColumn: "secret_encrypted", versionColumn: "key_version"},
	{databaseName: "users", table: "git_sync_settings", keyColumn: "id", valueColumn: "credential_encrypted", versionColumn: "key_version"},
	{databaseName: "users", table: "org_git_sync_settings", keyColumn: "org_id", valueColumn: "credential_encrypted", versionColumn: "key_version"},
}

// ReencryptEncryptedValues moves every declared ciphertext column in one
// logical database to the supplied current key. Each bounded batch commits
// independently, so startup can resume after interruption; rows already
// written with the current key are skipped by the callback.
func ReencryptEncryptedValues(ctx context.Context, db *DB, version int, reencrypt ReencryptValue) (EncryptionRotationResult, error) {
	if db == nil || db.DB == nil || reencrypt == nil || version < 1 {
		return EncryptionRotationResult{}, errors.New("database: invalid encryption rotation input")
	}
	if db.Name() != "server" && db.Name() != "users" {
		return EncryptionRotationResult{}, errors.New("database: encryption rotation requires a server or users database")
	}
	var result EncryptionRotationResult
	for _, column := range encryptedColumns {
		if column.databaseName != db.Name() {
			continue
		}
		updated, err := reencryptEncryptedColumn(ctx, db, column, version, reencrypt)
		result.RowsReencrypted += updated
		if err != nil {
			return result, err
		}
	}
	return result, nil
}

func reencryptEncryptedColumn(ctx context.Context, db *DB, column encryptedColumn, version int, reencrypt ReencryptValue) (int64, error) {
	table := TableName(db, column.table)
	var cursor any
	var changedRows int64
	for {
		var batch []encryptedRotationRow
		var batchChanged int64
		err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
			query, args := encryptedRotationSelect(column, table, cursor)
			args = append(args, encryptionRotationBatchSize)
			rows, err := tx.QueryContext(ctx, query, args...)
			if err != nil {
				return fmt.Errorf("database: read encrypted %s.%s rows: %w", column.table, column.valueColumn, err)
			}
			for rows.Next() {
				row, err := scanEncryptedRotationRow(rows)
				if err != nil {
					_ = rows.Close()
					return fmt.Errorf("database: scan encrypted %s.%s row: %w", column.table, column.valueColumn, err)
				}
				batch = append(batch, row)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return fmt.Errorf("database: read encrypted %s.%s rows: %w", column.table, column.valueColumn, err)
			}
			if err := rows.Close(); err != nil {
				return fmt.Errorf("database: close encrypted %s.%s rows: %w", column.table, column.valueColumn, err)
			}
			for _, row := range batch {
				cursor = row.key
				plainCiphertext := strings.TrimPrefix(row.value, column.marker)
				replacement, changed, err := reencrypt(plainCiphertext)
				if err != nil {
					return fmt.Errorf("database: re-encrypt %s row %v column %s: %w", column.table, row.key, column.valueColumn, err)
				}
				if !changed {
					continue
				}
				if column.marker != "" {
					replacement = column.marker + replacement
				}
				args := []any{encryptedRotationValue(row.rawValue, replacement)}
				if column.versionColumn != "" {
					args = append(args, version)
				}
				args = append(args, row.key, row.rawValue)
				query := encryptedRotationUpdate(column, table)
				updated, err := tx.ExecContext(ctx, query, args...)
				if err != nil {
					return fmt.Errorf("database: update encrypted %s row %v column %s: %w", column.table, row.key, column.valueColumn, err)
				}
				n, err := updated.RowsAffected()
				if err != nil {
					return fmt.Errorf("database: count encrypted %s row updates: %w", column.table, err)
				}
				if n != 1 {
					return fmt.Errorf("database: encrypted %s row %v changed during key rotation", column.table, row.key)
				}
				batchChanged += n
			}
			return nil
		})
		if err != nil {
			return changedRows, err
		}
		changedRows += batchChanged
		if len(batch) < encryptionRotationBatchSize {
			return changedRows, nil
		}
	}
}

type encryptedRotationRow struct {
	key      any
	rawValue any
	value    string
}

func encryptedRotationSelect(column encryptedColumn, table string, cursor any) (string, []any) {
	query := "SELECT " + column.keyColumn + ", " + column.valueColumn + " FROM " + table
	where := []string{column.valueColumn + " IS NOT NULL", column.valueColumn + " <> ''"}
	var args []any
	if column.filterColumn != "" {
		where = append(where, column.filterColumn+" = ?")
		args = append(args, column.filterValue)
	}
	if cursor != nil {
		where = append(where, column.keyColumn+" > ?")
		args = append(args, cursor)
	}
	return query + " WHERE " + strings.Join(where, " AND ") + " ORDER BY " + column.keyColumn + " LIMIT ?", args
}

func scanEncryptedRotationRow(rows *sql.Rows) (encryptedRotationRow, error) {
	var row encryptedRotationRow
	if err := rows.Scan(&row.key, &row.rawValue); err != nil {
		return encryptedRotationRow{}, err
	}
	switch value := row.rawValue.(type) {
	case string:
		row.value = value
	case []byte:
		row.value = string(value)
	default:
		return encryptedRotationRow{}, fmt.Errorf("unsupported ciphertext storage type %T", row.rawValue)
	}
	return row, nil
}

func encryptedRotationValue(original any, replacement string) any {
	if _, ok := original.([]byte); ok {
		return []byte(replacement)
	}
	return replacement
}

func encryptedRotationUpdate(column encryptedColumn, table string) string {
	sets := column.valueColumn + " = ?"
	if column.versionColumn != "" {
		sets += ", " + column.versionColumn + " = ?"
	}
	return "UPDATE " + table + " SET " + sets + " WHERE " + column.keyColumn + " = ? AND " + column.valueColumn + " = ?"
}
