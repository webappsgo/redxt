package database

import (
	"context"
	"database/sql"
	"fmt"
)

type legacyPrivacySubject struct {
	userID     int64
	subjectRef string
	createdAt  int64
}

func migratePrivacySubjects(ctx context.Context, db *DB) error {
	ctx, cancel := withTimeout(ctx, TimeoutMigration)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: privacy subjects: begin migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT user_id, subject_ref, created_at FROM privacy_requests
		WHERE user_id IS NOT NULL ORDER BY user_id, created_at, id`)
	if err != nil {
		return fmt.Errorf("database: privacy subjects: read existing requests: %w", err)
	}
	firstByUser := make(map[int64]legacyPrivacySubject)
	for rows.Next() {
		var subject legacyPrivacySubject
		if err := rows.Scan(&subject.userID, &subject.subjectRef, &subject.createdAt); err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: privacy subjects: scan request: %w", err)
		}
		if _, exists := firstByUser[subject.userID]; !exists {
			firstByUser[subject.userID] = subject
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("database: privacy subjects: read requests: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("database: privacy subjects: close requests: %w", err)
	}
	for _, legacy := range firstByUser {
		if legacy.subjectRef == "" {
			return fmt.Errorf("database: privacy subjects: request for user %d has an empty subject reference", legacy.userID)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_subjects (subject_ref, user_id, created_at)
			VALUES (?, ?, ?) ON CONFLICT (user_id) DO NOTHING`, legacy.subjectRef, legacy.userID, legacy.createdAt); err != nil {
			return fmt.Errorf("database: privacy subjects: register user %d: %w", legacy.userID, err)
		}
		var subjectRef string
		if err := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_subjects WHERE user_id = ?`, legacy.userID).Scan(&subjectRef); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("database: privacy subjects: mapping missing for user %d", legacy.userID)
			}
			return fmt.Errorf("database: privacy subjects: read mapping for user %d: %w", legacy.userID, err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET subject_ref = ? WHERE user_id = ? AND subject_ref <> ?`, subjectRef, legacy.userID, subjectRef); err != nil {
			return fmt.Errorf("database: privacy subjects: normalize requests for user %d: %w", legacy.userID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("database: privacy subjects: commit migration: %w", err)
	}
	return nil
}
