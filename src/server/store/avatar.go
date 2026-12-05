package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/webappsgo/redxt/src/avatar"
	"github.com/webappsgo/redxt/src/database"
)

// SaveUserAvatar stores normalized PNGs with the account row they belong to.
func (s *Store) SaveUserAvatar(ctx context.Context, userID int64, asset avatar.Asset) error {
	if userID < 1 || !validAvatarAsset(asset) {
		return errors.New("store: invalid user avatar")
	}
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO user_avatars
			(user_id, mime_type, original_png, size_256, size_128, size_64, size_32, updated_at)
			VALUES (?, 'image/png', ?, ?, ?, ?, ?, ?)
			ON CONFLICT(user_id) DO UPDATE SET mime_type = excluded.mime_type, original_png = excluded.original_png,
			size_256 = excluded.size_256, size_128 = excluded.size_128, size_64 = excluded.size_64,
			size_32 = excluded.size_32, updated_at = excluded.updated_at`,
			userID, asset.Original, asset.Variants[256], asset.Variants[128], asset.Variants[64], asset.Variants[32], database.FormatTime(now()))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE users SET avatar_type = 'upload', avatar_url = ?, updated_at = ? WHERE id = ?`,
			fmt.Sprintf("/uploads/avatars/user_%d_original.png", userID), database.FormatTime(now()), userID)
		return err
	})
}

// SaveOrgAvatar stores normalized PNGs with the organization row they belong to.
func (s *Store) SaveOrgAvatar(ctx context.Context, orgID int64, asset avatar.Asset) error {
	if orgID < 1 || !validAvatarAsset(asset) {
		return errors.New("store: invalid organization avatar")
	}
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO organization_avatars
			(org_id, mime_type, original_png, size_256, size_128, size_64, size_32, updated_at)
			VALUES (?, 'image/png', ?, ?, ?, ?, ?, ?)
			ON CONFLICT(org_id) DO UPDATE SET mime_type = excluded.mime_type, original_png = excluded.original_png,
			size_256 = excluded.size_256, size_128 = excluded.size_128, size_64 = excluded.size_64,
			size_32 = excluded.size_32, updated_at = excluded.updated_at`,
			orgID, asset.Original, asset.Variants[256], asset.Variants[128], asset.Variants[64], asset.Variants[32], database.FormatTime(now()))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE organizations SET avatar_type = 'upload', avatar_url = ?, updated_at = ? WHERE id = ?`,
			fmt.Sprintf("/uploads/avatars/org_%d_original.png", orgID), database.FormatTime(now()), orgID)
		return err
	})
}

// UserAvatarAsset returns the binary profile asset for inclusion in an export
// or a private owner authorized avatar response.
func (s *Store) UserAvatarAsset(ctx context.Context, userID int64) (avatar.Asset, error) {
	var encoded avatarAssetRow
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&encoded.Original, &encoded.Size256, &encoded.Size128, &encoded.Size64, &encoded.Size32)
	}, `SELECT original_png, size_256, size_128, size_64, size_32 FROM user_avatars WHERE user_id = ?`, userID)
	return encoded.asset(), notFound(err)
}

// OrgAvatarAsset returns one organization's raster variants.
func (s *Store) OrgAvatarAsset(ctx context.Context, orgID int64) (avatar.Asset, error) {
	var encoded avatarAssetRow
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&encoded.Original, &encoded.Size256, &encoded.Size128, &encoded.Size64, &encoded.Size32)
	}, `SELECT original_png, size_256, size_128, size_64, size_32 FROM organization_avatars WHERE org_id = ?`, orgID)
	return encoded.asset(), notFound(err)
}

// ResetUserAvatar switches the user to Gravatar and removes the uploaded copy.
func (s *Store) ResetUserAvatar(ctx context.Context, userID int64) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_avatars WHERE user_id = ?`, userID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE users SET avatar_type = 'gravatar', avatar_url = '', updated_at = ? WHERE id = ?`, database.FormatTime(now()), userID)
		return affected(result, err)
	})
}

// ResetOrgAvatar switches the organization to Gravatar and removes its upload.
func (s *Store) ResetOrgAvatar(ctx context.Context, orgID int64) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM organization_avatars WHERE org_id = ?`, orgID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE organizations SET avatar_type = 'gravatar', avatar_url = '', updated_at = ? WHERE id = ?`, database.FormatTime(now()), orgID)
		return affected(result, err)
	})
}

// SetUserAvatarSelection selects an already stored upload without accepting a caller URL.
func (s *Store) SetUserAvatarSelection(ctx context.Context, userID int64, kind, path string) error {
	if kind != "upload" || userID < 1 || path != fmt.Sprintf("/uploads/avatars/user_%d_original.png", userID) {
		return errors.New("store: invalid user avatar selection")
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE users SET avatar_type = 'upload', avatar_url = ?, updated_at = ? WHERE id = ?`, path, database.FormatTime(now()), userID)
	return affected(result, err)
}

// SetOrgAvatarSelection selects an already stored upload without accepting a caller URL.
func (s *Store) SetOrgAvatarSelection(ctx context.Context, orgID int64, kind, path string) error {
	if kind != "upload" || orgID < 1 || path != fmt.Sprintf("/uploads/avatars/org_%d_original.png", orgID) {
		return errors.New("store: invalid organization avatar selection")
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE organizations SET avatar_type = 'upload', avatar_url = ?, updated_at = ? WHERE id = ?`, path, database.FormatTime(now()), orgID)
	return affected(result, err)
}

type avatarAssetRow struct {
	Original []byte
	Size256  []byte
	Size128  []byte
	Size64   []byte
	Size32   []byte
}

func (r avatarAssetRow) asset() avatar.Asset {
	return avatar.Asset{Original: r.Original, Variants: map[int][]byte{256: r.Size256, 128: r.Size128, 64: r.Size64, 32: r.Size32}}
}

func validAvatarAsset(asset avatar.Asset) bool {
	if len(asset.Original) == 0 || len(asset.Variants) != 4 {
		return false
	}
	for _, size := range []int{256, 128, 64, 32} {
		if len(asset.Variants[size]) == 0 {
			return false
		}
	}
	return true
}
