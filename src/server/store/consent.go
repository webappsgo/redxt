package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// UserConsent is one append-only optional-consent decision.
type UserConsent struct {
	ID            int64
	Category      string
	Value         bool
	PolicyVersion string
	Source        string
	CreatedAt     time.Time
}

// AppendUserConsents records each category as an independent history row.
func (s *Store) AppendUserConsents(ctx context.Context, userID int64, values map[string]bool, policyVersion, source string, at time.Time) error {
	if userID < 1 || len(values) == 0 || policyVersion == "" || (source != "account_update" && source != "user_import") {
		return errors.New("store: invalid consent update")
	}
	categories := make([]string, 0, len(values))
	for category := range values {
		if category != "preferences" && category != "analytics" {
			return errors.New("store: invalid consent category")
		}
		categories = append(categories, category)
	}
	sort.Strings(categories)
	at = at.UTC().Truncate(time.Second)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		for _, category := range categories {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_consents
				(user_id, category, value, policy_version, source, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
				userID, category, boolInt(values[category]), policyVersion, source, at.Unix()); err != nil {
				return err
			}
		}
		return nil
	})
}

// UserConsentHistory returns chronological history and the latest value for
// every category belonging to one authenticated account.
func (s *Store) UserConsentHistory(ctx context.Context, userID int64) ([]UserConsent, map[string]bool, error) {
	if userID < 1 {
		return nil, nil, ErrNotFound
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT id, category, value, policy_version, source, created_at FROM user_consents WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var history []UserConsent
	latest := make(map[string]bool, 2)
	for rows.Next() {
		var record UserConsent
		var value int
		var created int64
		if err := rows.Scan(&record.ID, &record.Category, &value, &record.PolicyVersion, &record.Source, &created); err != nil {
			return nil, nil, err
		}
		record.Value = value == 1
		record.CreatedAt = time.Unix(created, 0).UTC()
		history = append(history, record)
		latest[record.Category] = record.Value
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return history, latest, nil
}
