package database

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"
)

// ErrInvalidDeliveryView reports a malformed one-use disclosure record.
var ErrInvalidDeliveryView = errors.New("database: invalid delivery view")

// DeliveryView contains the encrypted one-use value shown after a POST.
type DeliveryView struct {
	IDHash         string
	OwnerType      string
	OwnerID        int64
	ValueEncrypted string
	PagePath       string
	ExpiresAt      time.Time
}

// PutDeliveryView inserts a one-use encrypted disclosure scoped to one account.
func PutDeliveryView(ctx context.Context, db *DB, view DeliveryView) error {
	if db == nil || !validDeliveryView(view) || view.ExpiresAt.UTC().Unix() <= time.Now().UTC().Unix() {
		return ErrInvalidDeliveryView
	}
	_, err := ExecContext(ctx, db, TimeoutWrite,
		`INSERT INTO delivery_views (id_hash, owner_type, owner_id, value_enc, page_path, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		view.IDHash, view.OwnerType, view.OwnerID, view.ValueEncrypted, view.PagePath, view.ExpiresAt.UTC().Unix())
	if err != nil {
		return fmt.Errorf("database: store delivery view: %w", err)
	}
	return nil
}

// ReadDeliveryView returns an unexpired disclosure without consuming it.
func ReadDeliveryView(ctx context.Context, db *DB, idHash, ownerType string, ownerID int64, now time.Time) (DeliveryView, bool, error) {
	if now.IsZero() || db == nil || !validDeliveryView(DeliveryView{
		IDHash: idHash, OwnerType: ownerType, OwnerID: ownerID,
		ValueEncrypted: "v1:x", PagePath: "/", ExpiresAt: now.Add(time.Second),
	}) {
		return DeliveryView{}, false, ErrInvalidDeliveryView
	}
	var view DeliveryView
	var expiresAt int64
	err := QueryRowContext(ctx, db, TimeoutSimple,
		func(row *sql.Row) error {
			return row.Scan(&view.ValueEncrypted, &view.PagePath, &expiresAt)
		},
		`SELECT value_enc, page_path, expires_at FROM delivery_views WHERE id_hash = ? AND owner_type = ? AND owner_id = ? AND expires_at > ?`,
		idHash, ownerType, ownerID, now.UTC().Unix())
	if errors.Is(err, sql.ErrNoRows) {
		return DeliveryView{}, false, nil
	}
	if err != nil {
		return DeliveryView{}, false, fmt.Errorf("database: read delivery view: %w", err)
	}
	view.IDHash = idHash
	view.OwnerType = ownerType
	view.OwnerID = ownerID
	view.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	return view, true, nil
}

// ConsumeDeliveryView atomically reads and deletes a disclosure for its owner.
func ConsumeDeliveryView(ctx context.Context, db *DB, idHash, ownerType string, ownerID int64, now time.Time) (DeliveryView, bool, error) {
	if now.IsZero() || db == nil || !validDeliveryView(DeliveryView{
		IDHash: idHash, OwnerType: ownerType, OwnerID: ownerID,
		ValueEncrypted: "v1:x", PagePath: "/", ExpiresAt: now.Add(time.Second),
	}) {
		return DeliveryView{}, false, ErrInvalidDeliveryView
	}
	var view DeliveryView
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		var expiresAt int64
		err := tx.QueryRowContext(ctx, `SELECT value_enc, page_path, expires_at FROM delivery_views WHERE id_hash = ? AND owner_type = ? AND owner_id = ? AND expires_at > ?`,
			idHash, ownerType, ownerID, now.UTC().Unix()).Scan(&view.ValueEncrypted, &view.PagePath, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("database: read delivery view: %w", err)
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM delivery_views WHERE id_hash = ? AND owner_type = ? AND owner_id = ? AND value_enc = ? AND expires_at > ?`,
			idHash, ownerType, ownerID, view.ValueEncrypted, now.UTC().Unix())
		if err != nil {
			return fmt.Errorf("database: consume delivery view: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("database: verify delivery view consumption: %w", err)
		}
		if count != 1 {
			view = DeliveryView{}
			return nil
		}
		view.IDHash = idHash
		view.OwnerType = ownerType
		view.OwnerID = ownerID
		view.ExpiresAt = time.Unix(expiresAt, 0).UTC()
		return nil
	})
	if err != nil {
		return DeliveryView{}, false, err
	}
	return view, view.ValueEncrypted != "", nil
}

// DeleteExpiredDeliveryViews removes disclosures whose expiration has passed.
func DeleteExpiredDeliveryViews(ctx context.Context, db *DB, now time.Time) (int64, error) {
	if db == nil || now.IsZero() {
		return 0, ErrInvalidDeliveryView
	}
	result, err := ExecContext(ctx, db, TimeoutWrite, `DELETE FROM delivery_views WHERE expires_at <= ?`, now.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("database: remove expired delivery views: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("database: count expired delivery views: %w", err)
	}
	return count, nil
}

func validDeliveryView(view DeliveryView) bool {
	if len(view.IDHash) != 64 || view.OwnerID <= 0 || view.ValueEncrypted == "" || view.ExpiresAt.IsZero() {
		return false
	}
	if _, err := hex.DecodeString(view.IDHash); err != nil || strings.ToLower(view.IDHash) != view.IDHash {
		return false
	}
	if view.OwnerType != "admin" && view.OwnerType != "user" {
		return false
	}
	parsed, err := url.ParseRequestURI(view.PagePath)
	if err != nil || !strings.HasPrefix(view.PagePath, "/") || strings.HasPrefix(view.PagePath, "//") ||
		parsed.IsAbs() || parsed.Host != "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		strings.ContainsAny(view.PagePath, "?#\r\n") || path.Clean(parsed.Path) != parsed.Path {
		return false
	}
	return true
}
