package backup

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

const appSecretsFile = "app_secrets.json"

var appSecretNames = []string{
	"installation_secret",
	"installation_secret_previous",
	"installation_secret_previous_until",
	"cookie_signing_key",
	"cookie_signing_key_previous",
	"cookie_signing_key_previous_until",
	"csrf_token_secret",
	"csrf_token_secret_previous",
	"csrf_token_secret_previous_until",
	"encryption_key_previous",
	"encryption_key_previous_until",
}

var appSecretCurrentNames = []string{
	"installation_secret",
	"cookie_signing_key",
	"csrf_token_secret",
}

type appSecretQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

type appSecretDBRow struct {
	Name           string
	Version        int
	Value          string
	UpdatedAt      string
	ExpiresAt      string
	RevokedForNode string
}

type appSecretBackupRow struct {
	Name      string `json:"name"`
	Version   int    `json:"version"`
	Value     string `json:"value"`
	UpdatedAt string `json:"updated_at"`
}

func exportAppSecrets(ctx context.Context, db appSecretQueryer) ([]byte, error) {
	if db == nil {
		return []byte("[]"), nil
	}
	args := make([]any, len(appSecretNames))
	for i, name := range appSecretNames {
		args[i] = name
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")
	query := `SELECT name, version, value, CAST(created_at AS TEXT),
	                 COALESCE(CAST(expires_at AS TEXT), ''), COALESCE(revoked_for_node, '')
	          FROM app_secrets WHERE name IN (` + placeholders + `) ORDER BY name, version`
	queryCtx, cancel := context.WithTimeout(ctx, database.TimeoutBulk)
	defer cancel()
	rows, err := db.QueryContext(queryCtx, query, args...)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return []byte("[]"), nil
		}
		return nil, fmt.Errorf("backup: query application secrets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	byName := make(map[string][]appSecretDBRow, len(appSecretNames))
	for rows.Next() {
		var row appSecretDBRow
		if err := rows.Scan(&row.Name, &row.Version, &row.Value, &row.UpdatedAt, &row.ExpiresAt, &row.RevokedForNode); err != nil {
			return nil, fmt.Errorf("backup: read application secrets: %w", err)
		}
		byName[row.Name] = append(byName[row.Name], row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("backup: read application secrets: %w", err)
	}

	selected := make(map[string]appSecretBackupRow, len(appSecretNames))
	for _, name := range appSecretCurrentNames {
		versions := byName[name]
		if len(versions) == 0 {
			continue
		}
		latest := versions[len(versions)-1]
		row, err := makeAppSecretBackupRow(name, latest.Version, latest.Value, latest.UpdatedAt)
		if err != nil {
			return nil, err
		}
		selected[name] = row
		if len(versions) > 1 {
			previous := versions[len(versions)-2]
			previousRow, err := makeAppSecretBackupRow(name+"_previous", previous.Version, previous.Value, previous.UpdatedAt)
			if err != nil {
				return nil, err
			}
			selected[previousRow.Name] = previousRow
			if previous.ExpiresAt != "" {
				until, err := canonicalTimestamp(previous.ExpiresAt)
				if err != nil {
					return nil, fmt.Errorf("backup: parse previous application secret expiry: %w", err)
				}
				untilRow, err := makeAppSecretBackupRow(name+"_previous_until", previous.Version, until, previous.UpdatedAt)
				if err != nil {
					return nil, err
				}
				selected[untilRow.Name] = untilRow
			}
		}
	}
	for _, name := range appSecretNames {
		if isCurrentAppSecretName(name) {
			continue
		}
		versions := byName[name]
		if len(versions) == 0 {
			continue
		}
		latest := versions[len(versions)-1]
		row, err := makeAppSecretBackupRow(name, latest.Version, latest.Value, latest.UpdatedAt)
		if err != nil {
			return nil, err
		}
		selected[name] = row
	}
	result := make([]appSecretBackupRow, 0, len(selected))
	for _, row := range selected {
		result = append(result, row)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("backup: encode application secrets: %w", err)
	}
	return encoded, nil
}

func isCurrentAppSecretName(name string) bool {
	for _, current := range appSecretCurrentNames {
		if current == name {
			return true
		}
	}
	return false
}

func makeAppSecretBackupRow(name string, version int, value, updatedAt string) (appSecretBackupRow, error) {
	stamp, err := canonicalTimestamp(updatedAt)
	if err != nil {
		return appSecretBackupRow{}, fmt.Errorf("backup: parse application secret timestamp: %w", err)
	}
	return appSecretBackupRow{Name: name, Version: version, Value: value, UpdatedAt: stamp}, nil
}

func canonicalTimestamp(value string) (string, error) {
	for _, layout := range []string{time.RFC3339Nano, database.TimeLayout} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Format(time.RFC3339), nil
		}
	}
	return "", fmt.Errorf("invalid UTC timestamp")
}

func validateAppSecrets(data []byte) ([]appSecretBackupRow, error) {
	var rows []appSecretBackupRow
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("backup: parse %s: %w", appSecretsFile, err)
	}
	if len(rows) > len(appSecretNames) {
		return nil, fmt.Errorf("backup: %s contains too many rows", appSecretsFile)
	}
	allowed := make(map[string]struct{}, len(appSecretNames))
	for _, name := range appSecretNames {
		allowed[name] = struct{}{}
	}
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		if _, ok := allowed[row.Name]; !ok {
			return nil, fmt.Errorf("backup: %s contains an unsupported secret name", appSecretsFile)
		}
		if _, ok := seen[row.Name]; ok {
			return nil, fmt.Errorf("backup: %s contains duplicate secret names", appSecretsFile)
		}
		seen[row.Name] = struct{}{}
		if row.Version < 1 || row.Value == "" || len(row.Value) > 4096 {
			return nil, fmt.Errorf("backup: %s contains an invalid secret row", appSecretsFile)
		}
		if _, err := time.Parse(time.RFC3339, row.UpdatedAt); err != nil {
			return nil, fmt.Errorf("backup: %s contains an invalid updated_at value", appSecretsFile)
		}
		if strings.HasSuffix(row.Name, "_until") {
			if _, err := time.Parse(time.RFC3339, row.Value); err != nil {
				return nil, fmt.Errorf("backup: %s contains an invalid previous-secret expiry", appSecretsFile)
			}
		} else if _, err := base64.StdEncoding.DecodeString(row.Value); err != nil {
			return nil, fmt.Errorf("backup: %s contains an invalid encoded secret", appSecretsFile)
		}
	}
	return rows, nil
}

func restoreAppSecrets(ctx context.Context, db *database.DB, data []byte) error {
	rows, err := validateAppSecrets(data)
	if err != nil {
		return err
	}
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		return fmt.Errorf("backup: prepare application-secret database: %w", err)
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(appSecretNames)), ",")
	args := make([]any, len(appSecretNames))
	for i, name := range appSecretNames {
		args[i] = name
	}
	return database.WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN (`+placeholders+`)`, args...); err != nil {
			return fmt.Errorf("backup: replace application secrets: %w", err)
		}
		return insertRestoredAppSecrets(ctx, tx, rows, "app_secrets")
	})
}

func restoreRemoteAppSecretsIfEmpty(ctx context.Context, db *database.DB, data []byte) error {
	rows, err := validateAppSecrets(data)
	if err != nil {
		return err
	}
	return database.WithTransactionOpts(ctx, db, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		if err := database.LockRemoteAppSecrets(ctx, tx, db); err != nil {
			return err
		}
		var found int
		query := `SELECT 1 FROM srv_app_secrets LIMIT 1`
		if db.Driver() == database.DriverMSSQL {
			query = `SELECT TOP 1 1 FROM srv_app_secrets`
		}
		err := tx.QueryRowContext(ctx, query).Scan(&found)
		if err == nil {
			return nil
		}
		if err != sql.ErrNoRows {
			return fmt.Errorf("backup: inspect remote application secrets: %w", err)
		}
		return insertRestoredAppSecrets(ctx, tx, rows, "srv_app_secrets")
	})
}

func insertRestoredAppSecrets(ctx context.Context, tx *sql.Tx, rows []appSecretBackupRow, table string) error {
	previousUntil := make(map[string]time.Time)
	for _, row := range rows {
		if strings.HasSuffix(row.Name, "_previous_until") {
			until, _ := time.Parse(time.RFC3339, row.Value)
			previousUntil[strings.TrimSuffix(row.Name, "_previous_until")] = until
		}
	}
	for _, row := range rows {
		if strings.HasSuffix(row.Name, "_previous_until") {
			continue
		}
		updated, _ := time.Parse(time.RFC3339, row.UpdatedAt)
		name := row.Name
		expiresAt := any(nil)
		if strings.HasSuffix(name, "_previous") {
			base := strings.TrimSuffix(name, "_previous")
			if isCurrentAppSecretName(base) {
				name = base
			}
			if until, ok := previousUntil[base]; ok {
				expiresAt = database.FormatTime(until)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO `+table+` (name, version, value, created_at, expires_at, revoked_for_node)
			 VALUES (?, ?, ?, ?, ?, NULL)`, name, row.Version, row.Value, database.FormatTime(updated), expiresAt); err != nil {
			return fmt.Errorf("backup: restore application secret row %s: %w", row.Name, err)
		}
	}
	return nil
}
