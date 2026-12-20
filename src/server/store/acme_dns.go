package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/webappsgo/redxt/src/database"
)

type ACMEDNSAccount struct {
	Username     string
	PasswordHash string
	OrgID        int64
	ZoneID       int64
	Subdomain    string
	Hostname     string
	RecordID     int64
	AllowFrom    string
	TXTValue     string
}

// CreateACMEDNSAccount creates one challenge-only TXT name under an active
// primary zone and persists only the account password digest.
func (s *Store) CreateACMEDNSAccount(ctx context.Context, parent, username, passwordHash, subdomain, allowFrom string) (ACMEDNSAccount, error) {
	zone, err := s.ActiveDDNSParentZone(ctx, parent)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ACMEDNSAccount{}, ErrNotFound
		}
		return ACMEDNSAccount{}, err
	}
	if zone.Kind != "primary" {
		return ACMEDNSAccount{}, ErrNotFound
	}
	hostname := subdomain + "." + zone.Name
	account := ACMEDNSAccount{
		Username: username, PasswordHash: passwordHash, OrgID: zone.OrgID,
		ZoneID: zone.ID, Subdomain: subdomain, Hostname: hostname, AllowFrom: allowFrom,
	}
	err = database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var conflicts int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = ?`, zone.ID, hostname).Scan(&conflicts); err != nil {
			return err
		}
		if conflicts > 0 {
			return ErrConflict
		}
		timestamp := database.FormatTime(now())
		result, err := tx.ExecContext(ctx,
			`INSERT INTO records (zone_id, name, type, class, ttl, rdata, healthy, disabled, created_at, updated_at)
			 VALUES (?, ?, 'TXT', 'IN', ?, '""', 1, 0, ?, ?)`,
			zone.ID, hostname, zone.DefaultTTL, timestamp, timestamp)
		if err != nil {
			return err
		}
		account.RecordID, err = result.LastInsertId()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO acme_dns_accounts (username, password_hash, org_id, zone_id, subdomain, hostname, record_id, allowfrom, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			account.Username, account.PasswordHash, account.OrgID, account.ZoneID,
			account.Subdomain, account.Hostname, account.RecordID, account.AllowFrom, timestamp, timestamp); err != nil {
			return err
		}
		return appendZoneVersionTx(ctx, tx, zone.OrgID, zone.ID, 0)
	})
	if isUniqueViolation(err) {
		return ACMEDNSAccount{}, ErrConflict
	}
	if err != nil {
		return ACMEDNSAccount{}, err
	}
	return account, nil
}

func (s *Store) ACMEDNSAccountByUsername(ctx context.Context, username string) (ACMEDNSAccount, error) {
	var account ACMEDNSAccount
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&account.Username, &account.PasswordHash, &account.OrgID, &account.ZoneID,
			&account.Subdomain, &account.Hostname, &account.RecordID, &account.AllowFrom, &account.TXTValue)
	}, `SELECT username, password_hash, org_id, zone_id, subdomain, hostname, record_id, allowfrom, txt_value
		FROM acme_dns_accounts WHERE username = ?`, username)
	return account, notFound(err)
}

// UpdateACMEDNSTXT replaces only the TXT row owned by the authenticated
// account and records a zone version in the same transaction.
func (s *Store) UpdateACMEDNSTXT(ctx context.Context, username, value string) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var orgID, zoneID, recordID int64
		err := tx.QueryRowContext(ctx,
			`SELECT org_id, zone_id, record_id FROM acme_dns_accounts WHERE username = ?`, username).
			Scan(&orgID, &zoneID, &recordID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		timestamp := database.FormatTime(now())
		result, err := tx.ExecContext(ctx,
			`UPDATE records SET rdata = ?, updated_at = ? WHERE id = ? AND zone_id = ? AND type = 'TXT'`,
			"\""+value+"\"", timestamp, recordID, zoneID)
		if err != nil {
			return err
		}
		if err := affected(result, nil); err != nil {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE acme_dns_accounts SET txt_value = ?, updated_at = ? WHERE username = ?`, value, timestamp, username); err != nil {
			return err
		}
		return appendZoneVersionTx(ctx, tx, orgID, zoneID, 0)
	})
}
