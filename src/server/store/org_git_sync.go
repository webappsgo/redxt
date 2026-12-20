package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// OrgGitSync contains stored settings. Credentials remain ciphertext and are
// never copied into API views.
type OrgGitSync struct {
	OrgID               int64
	RemoteURL           string
	Branch              string
	AuthType            string
	CredentialUsername  string
	CredentialEncrypted string
	KeyVersion          int
	PushOnChange        bool
	Enabled             bool
	LastPushAt          *time.Time
	LastRevision        string
	LastError           string
	UpdatedAt           time.Time
}

func scanOrgGitSync(scan func(...any) error) (OrgGitSync, error) {
	var item OrgGitSync
	var pushOnChange, enabled int
	var lastPushAt, updatedAt any
	err := scan(&item.OrgID, &item.RemoteURL, &item.Branch, &item.AuthType,
		&item.CredentialUsername, &item.CredentialEncrypted, &item.KeyVersion, &pushOnChange, &enabled,
		&lastPushAt, &item.LastRevision, &item.LastError, &updatedAt)
	if err != nil {
		return OrgGitSync{}, err
	}
	item.PushOnChange, item.Enabled = pushOnChange != 0, enabled != 0
	if at := database.ScanTime(lastPushAt); !at.IsZero() {
		item.LastPushAt = &at
	}
	item.UpdatedAt = database.ScanTime(updatedAt)
	return item, nil
}

const orgGitSyncColumns = `org_id, remote_url, branch, auth_type, credential_username,
	credential_encrypted, key_version, push_on_change, enabled, last_push_at,
	last_revision, last_error, updated_at`

// OrgGitSyncSettings reads settings for only the requested organization.
// An absent row is a valid unconfigured state.
func (s *Store) OrgGitSyncSettings(ctx context.Context, orgID int64) (OrgGitSync, error) {
	var item OrgGitSync
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		item, scanErr = scanOrgGitSync(row.Scan)
		return scanErr
	}, `SELECT `+orgGitSyncColumns+` FROM org_git_sync_settings WHERE org_id = ?`, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return OrgGitSync{OrgID: orgID, Branch: "main", AuthType: "ssh", PushOnChange: true}, nil
	}
	return item, err
}

// SaveOrgGitSyncSettings atomically inserts or replaces one organization's
// settings without exposing a cross-tenant write path.
func (s *Store) SaveOrgGitSyncSettings(ctx context.Context, item OrgGitSync) error {
	_, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO org_git_sync_settings
			(org_id, remote_url, branch, auth_type, credential_username, credential_encrypted, key_version,
			 push_on_change, enabled, last_push_at, last_revision, last_error, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(org_id) DO UPDATE SET
			 remote_url = excluded.remote_url,
			 branch = excluded.branch,
			 auth_type = excluded.auth_type,
			 credential_username = excluded.credential_username,
			 credential_encrypted = excluded.credential_encrypted,
			 key_version = excluded.key_version,
			 push_on_change = excluded.push_on_change,
			 enabled = excluded.enabled,
			 updated_at = excluded.updated_at`,
		item.OrgID, item.RemoteURL, item.Branch, item.AuthType, item.CredentialUsername, item.CredentialEncrypted,
		item.KeyVersion, boolInt(item.PushOnChange), boolInt(item.Enabled), item.LastPushAt,
		item.LastRevision, item.LastError, database.FormatTime(now()))
	return err
}

// SetOrgGitSyncResult records a non-secret result for one organization.
func (s *Store) SetOrgGitSyncResult(ctx context.Context, orgID int64, pushedAt *time.Time, revision, failure string) error {
	_, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE org_git_sync_settings SET last_push_at = COALESCE(?, last_push_at),
			 last_revision = COALESCE(NULLIF(?, ''), last_revision), last_error = ?, updated_at = ? WHERE org_id = ?`,
		pushedAt, revision, failure, database.FormatTime(now()), orgID)
	return err
}
