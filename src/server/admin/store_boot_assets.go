package admin

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/webappsgo/redxt/src/database"
)

// BootAsset is the public metadata for one instance-published PXE asset.
// StorageKey is internal and is deliberately excluded from serialized output.
type BootAsset struct {
	ID                 int64     `json:"id"`
	Name               string    `json:"name"`
	OriginalFilename   string    `json:"original_filename"`
	StorageKey         string    `json:"-"`
	SizeBytes          int64     `json:"size_bytes"`
	SHA256             string    `json:"sha256"`
	SourceKind         string    `json:"source_kind"`
	SourceHost         string    `json:"source_host,omitempty"`
	State              string    `json:"state"`
	VerificationStatus string    `json:"verification_status"`
	CreatedBy          string    `json:"created_by"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// BootAssetAudit records one immutable catalog action. Details must contain
// sanitized metadata and must never contain credentials or complete URLs.
type BootAssetAudit struct {
	AssetID   *int64
	AssetName string
	Action    string
	ActorType string
	ActorID   string
	Details   string
	CreatedAt time.Time
}

const bootAssetColumns = `id, name, original_filename, storage_key, size_bytes, sha256,
	source_kind, source_host, state, verification_status, created_by, created_at, updated_at`

func scanBootAsset(scan func(...any) error) (BootAsset, error) {
	var asset BootAsset
	var createdAt, updatedAt any
	err := scan(&asset.ID, &asset.Name, &asset.OriginalFilename, &asset.StorageKey, &asset.SizeBytes,
		&asset.SHA256, &asset.SourceKind, &asset.SourceHost, &asset.State,
		&asset.VerificationStatus, &asset.CreatedBy, &createdAt, &updatedAt)
	if err != nil {
		return BootAsset{}, err
	}
	asset.CreatedAt = database.ScanTime(createdAt)
	asset.UpdatedAt = database.ScanTime(updatedAt)
	return asset, nil
}

// CreateBootAsset creates a pending asset record after its bytes have been
// durably stored under the supplied opaque storage key.
func (s *Store) CreateBootAsset(ctx context.Context, asset BootAsset) (BootAsset, error) {
	if asset.State == "" {
		asset.State = "pending"
	}
	if asset.VerificationStatus == "" {
		asset.VerificationStatus = "pending"
	}
	if err := validateBootAsset(asset); err != nil {
		return BootAsset{}, err
	}
	ts := now()
	result, err := database.ExecContext(ctx, s.sessionDB, database.TimeoutWrite,
		`INSERT INTO boot_assets (name, original_filename, storage_key, size_bytes, sha256, source_kind,
		 source_host, state, verification_status, created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		strings.TrimSpace(asset.Name), strings.TrimSpace(asset.OriginalFilename), asset.StorageKey,
		asset.SizeBytes, strings.ToLower(asset.SHA256), asset.SourceKind, strings.ToLower(asset.SourceHost),
		asset.State, asset.VerificationStatus, asset.CreatedBy, database.FormatTime(ts), database.FormatTime(ts))
	if err != nil {
		return BootAsset{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return BootAsset{}, err
	}
	return s.BootAssetByID(ctx, id, true)
}

func validateBootAsset(asset BootAsset) error {
	if strings.TrimSpace(asset.Name) == "" || len(asset.Name) > 200 || containsControlCharacter(asset.Name) ||
		len(asset.OriginalFilename) > 255 || containsControlCharacter(asset.OriginalFilename) ||
		asset.OriginalFilename != "" && path.Base(asset.OriginalFilename) != asset.OriginalFilename {
		return errors.New("admin: invalid boot asset name")
	}
	if asset.StorageKey == "" || !fs.ValidPath(asset.StorageKey) || path.Clean(asset.StorageKey) != asset.StorageKey || strings.Contains(asset.StorageKey, `\`) {
		return errors.New("admin: invalid boot asset storage key")
	}
	if asset.SizeBytes <= 0 || len(asset.SHA256) != 64 {
		return errors.New("admin: invalid boot asset size or checksum")
	}
	if _, err := hex.DecodeString(asset.SHA256); err != nil {
		return errors.New("admin: invalid boot asset checksum")
	}
	if asset.SourceKind != "upload" && asset.SourceKind != "import" {
		return errors.New("admin: invalid boot asset source")
	}
	if asset.State == "" {
		asset.State = "pending"
	}
	if asset.State != "pending" && asset.State != "published" && asset.State != "revoked" && asset.State != "error" {
		return errors.New("admin: invalid boot asset state")
	}
	if asset.VerificationStatus == "" {
		asset.VerificationStatus = "pending"
	}
	if asset.VerificationStatus != "pending" && asset.VerificationStatus != "verified" && asset.VerificationStatus != "failed" && asset.VerificationStatus != "unchecked" {
		return errors.New("admin: invalid boot asset verification status")
	}
	return nil
}

func containsControlCharacter(value string) bool {
	return strings.IndexFunc(value, unicode.IsControl) >= 0
}

// BootAssetByID reads one catalog entry. Internal callers may include revoked
// assets for audit and cleanup; public callers should pass false.
func (s *Store) BootAssetByID(ctx context.Context, id int64, includeRevoked bool) (BootAsset, error) {
	query := `SELECT ` + bootAssetColumns + ` FROM boot_assets WHERE id = ?`
	if !includeRevoked {
		query += ` AND state <> 'revoked'`
	}
	var asset BootAsset
	err := database.QueryRowContext(ctx, s.sessionDB, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		asset, scanErr = scanBootAsset(row.Scan)
		return scanErr
	}, query, id)
	return asset, notFound(err)
}

// ListBootAssets returns a bounded page and omits revoked assets.
func (s *Store) ListBootAssets(ctx context.Context, limit, offset int) ([]BootAsset, error) {
	if limit < 1 || limit > 200 || offset < 0 {
		return nil, errors.New("admin: invalid boot asset page")
	}
	rows, cancel, err := database.QueryContext(ctx, s.sessionDB, database.TimeoutSimple,
		`SELECT `+bootAssetColumns+` FROM boot_assets WHERE state <> 'revoked' ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	assets := make([]BootAsset, 0)
	for rows.Next() {
		asset, scanErr := scanBootAsset(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		assets = append(assets, asset)
	}
	return assets, rows.Err()
}

// SetBootAssetState updates publication and verification status atomically.
func (s *Store) SetBootAssetState(ctx context.Context, id int64, state, verification string) error {
	if (state != "pending" && state != "published" && state != "revoked" && state != "error") ||
		(verification != "pending" && verification != "verified" && verification != "failed" && verification != "unchecked") {
		return errors.New("admin: invalid boot asset state")
	}
	result, err := database.ExecContext(ctx, s.sessionDB, database.TimeoutWrite,
		`UPDATE boot_assets SET state = ?, verification_status = ?, updated_at = ? WHERE id = ?`,
		state, verification, database.FormatTime(now()), id)
	return affected(result, err)
}

// BootAssetReferenceCount reports the number of active organization profiles
// that depend on an instance asset.
func (s *Store) BootAssetReferenceCount(ctx context.Context, assetID int64) (int64, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT asset_id, boot_selection FROM org_boot_profiles WHERE enabled = 1`)
	if err != nil {
		return 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var count int64
	for rows.Next() {
		var mainAssetID int64
		var selectionJSON []byte
		if err := rows.Scan(&mainAssetID, &selectionJSON); err != nil {
			return 0, err
		}
		if mainAssetID == assetID || orgBootProfileReferencesAsset(selectionJSON, assetID) {
			count++
		}
	}
	return count, rows.Err()
}

func orgBootProfileReferencesAsset(selectionJSON []byte, assetID int64) bool {
	var selection map[string]json.RawMessage
	if err := json.Unmarshal(selectionJSON, &selection); err != nil {
		return false
	}
	var referencedAssetID int64
	err := json.Unmarshal(selection["windows_iso_asset_id"], &referencedAssetID)
	return err == nil && referencedAssetID == assetID
}

// RevokeBootAsset blocks future reads while retaining its catalog row and
// audit references. Assets used by an enabled organization profile cannot be
// revoked.
func (s *Store) RevokeBootAsset(ctx context.Context, id int64) (BootAsset, error) {
	asset, err := s.BootAssetByID(ctx, id, false)
	if err != nil {
		return BootAsset{}, err
	}
	count, err := s.BootAssetReferenceCount(ctx, id)
	if err != nil {
		return BootAsset{}, err
	}
	if count > 0 {
		return BootAsset{}, ErrConflict
	}
	if err := s.SetBootAssetState(ctx, id, "revoked", asset.VerificationStatus); err != nil {
		return BootAsset{}, err
	}
	asset.State = "revoked"
	return asset, nil
}

// AppendBootAssetAudit appends a sanitized catalog action.
func (s *Store) AppendBootAssetAudit(ctx context.Context, event BootAssetAudit) error {
	if strings.TrimSpace(event.Action) == "" || len(event.Action) > 100 || len(event.AssetName) > 200 || len(event.Details) > 8192 {
		return errors.New("admin: invalid boot asset audit event")
	}
	if event.ActorType != "admin" && event.ActorType != "operator" && event.ActorType != "system" {
		return errors.New("admin: invalid boot asset audit actor")
	}
	if event.Details != "" && !json.Valid([]byte(event.Details)) {
		return errors.New("admin: invalid boot asset audit details")
	}
	if event.Details == "" {
		event.Details = "{}"
	}
	createdAt := event.CreatedAt
	if createdAt.IsZero() {
		createdAt = now()
	}
	_, err := database.ExecContext(ctx, s.sessionDB, database.TimeoutWrite,
		`INSERT INTO boot_asset_audit (asset_id, asset_name, action, actor_type, actor_id, details, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`, event.AssetID, event.AssetName, event.Action,
		event.ActorType, event.ActorID, event.Details, database.FormatTime(createdAt))
	return err
}

// BootAssetAuditEvents returns recent append-only catalog events.
func (s *Store) BootAssetAuditEvents(ctx context.Context, assetID *int64, limit int) ([]BootAssetAudit, error) {
	if limit < 1 || limit > 500 {
		return nil, fmt.Errorf("admin: invalid boot asset audit limit")
	}
	query := `SELECT asset_id, asset_name, action, actor_type, actor_id, details, created_at FROM boot_asset_audit`
	args := []any{}
	if assetID != nil {
		query += ` WHERE asset_id = ?`
		args = append(args, *assetID)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, cancel, err := database.QueryContext(ctx, s.sessionDB, database.TimeoutSimple, query, args...)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	events := make([]BootAssetAudit, 0)
	for rows.Next() {
		var event BootAssetAudit
		var id sql.NullInt64
		var created any
		if err := rows.Scan(&id, &event.AssetName, &event.Action, &event.ActorType, &event.ActorID, &event.Details, &created); err != nil {
			return nil, err
		}
		if id.Valid {
			event.AssetID = &id.Int64
		}
		event.CreatedAt = database.ScanTime(created)
		events = append(events, event)
	}
	return events, rows.Err()
}
