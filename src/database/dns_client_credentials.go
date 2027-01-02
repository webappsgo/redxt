package database

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DNSClientCredential stores hashes and certificate fingerprints for encrypted DNS clients.
type DNSClientCredential struct {
	ID                   string
	Name                 string
	DoHTokenSHA256       string
	DoTCertificateSHA256 string
	Enabled              bool
	CreatedAt            string
}

// ListDNSClientCredentials returns credential metadata for administrator views.
func ListDNSClientCredentials(ctx context.Context, db *DB) ([]DNSClientCredential, error) {
	if db == nil {
		return nil, errors.New("database: DNS client credentials require an open server database")
	}
	rows, cancel, err := QueryContext(ctx, db, TimeoutComplex, `
		SELECT id, name, COALESCE(doh_token_sha256, ''), COALESCE(dot_certificate_sha256, ''), enabled, created_at
		FROM dns_client_credentials ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("database: list DNS client credentials: %w", err)
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	result := []DNSClientCredential{}
	for rows.Next() {
		var item DNSClientCredential
		var enabled int
		if err := rows.Scan(&item.ID, &item.Name, &item.DoHTokenSHA256, &item.DoTCertificateSHA256, &enabled, &item.CreatedAt); err != nil {
			return nil, fmt.Errorf("database: scan DNS client credential: %w", err)
		}
		item.Enabled = enabled != 0
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: iterate DNS client credentials: %w", err)
	}
	return result, nil
}

// ListDNSClientCredentialGroups returns group names assigned to DNS credentials.
func ListDNSClientCredentialGroups(ctx context.Context, db *DB) (map[string][]string, error) {
	if db == nil {
		return nil, errors.New("database: DNS client credentials require an open server database")
	}
	rows, cancel, err := QueryContext(ctx, db, TimeoutComplex, `
		SELECT match_value, name FROM client_groups WHERE match_type = 'credential' ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("database: list DNS credential groups: %w", err)
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	result := make(map[string][]string)
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, fmt.Errorf("database: scan DNS credential group: %w", err)
		}
		result[id] = append(result[id], name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: iterate DNS credential groups: %w", err)
	}
	return result, nil
}

// FindDNSClientCredentialByDoHTokenHash resolves an enabled digest without returning secret material.
func FindDNSClientCredentialByDoHTokenHash(ctx context.Context, db *DB, digest string) (string, bool, error) {
	if db == nil || len(digest) != 64 || strings.TrimSpace(digest) == "" {
		return "", false, nil
	}
	return findDNSClientCredentialBySecret(ctx, db, "doh_token_sha256", digest)

}

// FindDNSClientCredentialByDoTCertificate resolves an enabled certificate fingerprint.
func FindDNSClientCredentialByDoTCertificate(ctx context.Context, db *DB, fingerprint string) (string, bool, error) {
	if db == nil || len(fingerprint) != 64 || strings.TrimSpace(fingerprint) == "" {
		return "", false, nil
	}
	return findDNSClientCredentialBySecret(ctx, db, "dot_certificate_sha256", fingerprint)
}

func findDNSClientCredentialBySecret(ctx context.Context, db *DB, column, presented string) (string, bool, error) {
	if column != "doh_token_sha256" && column != "dot_certificate_sha256" {
		return "", false, errors.New("database: unsupported DNS credential identity")
	}
	rows, cancel, err := QueryContext(ctx, db, TimeoutComplex, `SELECT id, `+column+` FROM dns_client_credentials WHERE enabled = 1 AND `+column+` <> ''`)
	if err != nil {
		return "", false, fmt.Errorf("database: find DNS client credential: %w", err)
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var matchedID string
	for rows.Next() {
		var id, stored string
		if err := rows.Scan(&id, &stored); err != nil {
			return "", false, fmt.Errorf("database: scan DNS client credential: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(stored), []byte(presented)) == 1 {
			matchedID = id
		}
	}
	if err := rows.Err(); err != nil {
		return "", false, fmt.Errorf("database: iterate DNS client credentials: %w", err)
	}
	if matchedID == "" {
		return "", false, nil
	}
	return matchedID, true, nil
}

// SaveDNSClientCredential creates or replaces one credential's transport identities.
func SaveDNSClientCredential(ctx context.Context, db *DB, item DNSClientCredential) error {
	if db == nil || strings.TrimSpace(item.ID) == "" || strings.TrimSpace(item.Name) == "" ||
		(item.DoHTokenSHA256 == "" && item.DoTCertificateSHA256 == "") {
		return errors.New("database: DNS client credential is incomplete")
	}
	_, err := ExecContext(ctx, db, TimeoutWrite, `
		INSERT INTO dns_client_credentials (id, name, doh_token_sha256, dot_certificate_sha256, enabled)
		VALUES (?, ?, NULLIF(?, ''), NULLIF(?, ''), ?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, doh_token_sha256=excluded.doh_token_sha256,
			dot_certificate_sha256=excluded.dot_certificate_sha256, enabled=excluded.enabled`,
		item.ID, item.Name, item.DoHTokenSHA256, item.DoTCertificateSHA256, boolInt(item.Enabled))
	if err != nil {
		return fmt.Errorf("database: save DNS client credential: %w", err)
	}
	return nil
}

// SaveDNSClientCredentialWithDelivery saves a credential change and its one-use disclosure atomically.
func SaveDNSClientCredentialWithDelivery(ctx context.Context, db *DB, item DNSClientCredential, view DeliveryView) error {
	if db == nil || strings.TrimSpace(item.ID) == "" || strings.TrimSpace(item.Name) == "" ||
		(item.DoHTokenSHA256 == "" && item.DoTCertificateSHA256 == "") || !validDeliveryView(view) ||
		view.ExpiresAt.UTC().Unix() <= time.Now().UTC().Unix() {
		return errors.New("database: DNS credential delivery is incomplete")
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO dns_client_credentials (id, name, doh_token_sha256, dot_certificate_sha256, enabled)
			VALUES (?, ?, NULLIF(?, ''), NULLIF(?, ''), ?)
			ON CONFLICT(id) DO UPDATE SET name=excluded.name, doh_token_sha256=excluded.doh_token_sha256,
				dot_certificate_sha256=excluded.dot_certificate_sha256, enabled=excluded.enabled`,
			item.ID, item.Name, item.DoHTokenSHA256, item.DoTCertificateSHA256, boolInt(item.Enabled)); err != nil {
			return fmt.Errorf("database: save DNS client credential: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO delivery_views (id_hash, owner_type, owner_id, value_enc, page_path, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
			view.IDHash, view.OwnerType, view.OwnerID, view.ValueEncrypted, view.PagePath, view.ExpiresAt.UTC().Unix()); err != nil {
			return fmt.Errorf("database: store DNS credential delivery: %w", err)
		}
		return nil
	})
}

// DeleteDNSClientCredential revokes a credential and removes forwarding references atomically.
func DeleteDNSClientCredential(ctx context.Context, db *DB, id string) error {
	if db == nil || strings.TrimSpace(id) == "" {
		return errors.New("database: DNS client credential ID is required")
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM dns_client_credentials WHERE id = ?`, id); err != nil {
			return fmt.Errorf("database: revoke DNS client credential: %w", err)
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM client_groups WHERE match_type = 'credential' AND match_value = ?`, id)
		if err != nil {
			return fmt.Errorf("database: remove revoked DNS client credential groups: %w", err)
		}
		return nil
	})
}
