package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

const ddnsHostColumns = `id, org_id, user_id, zone_id, hostname, last_ipv4,
	last_ipv6, last_txt, mx_exchange, mx_preference,
	COALESCE((SELECT alias_hostname FROM ddns_host_cname_records WHERE hostname_id = ddns_hostnames.id), ''),
	ttl, parked, parking_page, suspended,
	last_update_at, expires_at, created_at`

func scanDDNSHost(scan func(...any) error) (model.DDNSHost, error) {
	var host model.DDNSHost
	var ttl, mxPreference int64
	var cnameAlias string
	var parked, suspended int
	var lastUpdate, expires, created any
	err := scan(&host.ID, &host.OrgID, &host.UserID, &host.ZoneID, &host.Hostname,
		&host.LastIPv4, &host.LastIPv6, &host.LastTXT, &host.MXExchange, &mxPreference, &cnameAlias, &ttl, &parked,
		&host.ParkingPage, &suspended, &lastUpdate, &expires, &created)
	if err != nil {
		return model.DDNSHost{}, err
	}
	host.TTL, host.MXPreference, host.Parked, host.Suspended = uint32(ttl), uint16(mxPreference), parked != 0, suspended != 0
	host.CNAMEAlias = cnameAlias
	host.LastUpdateAt = timePointer(database.ScanTime(lastUpdate))
	host.ExpiresAt = timePointer(database.ScanTime(expires))
	host.CreatedAt = database.ScanTime(created)
	return host, nil
}

func insertDDNSMXRecord(ctx context.Context, tx *sql.Tx, host model.DDNSHost, hostID int64, createdAt time.Time) error {
	var collisions int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = ? AND type = 'MX'`, host.ZoneID, host.Hostname).Scan(&collisions); err != nil {
		return err
	}
	if collisions != 0 {
		return ErrConflict
	}
	now := database.FormatTime(createdAt)
	result, err := tx.ExecContext(ctx,
		`INSERT INTO records (zone_id, name, type, class, ttl, rdata, healthy, disabled, created_at, updated_at)
		 VALUES (?, ?, 'MX', 'IN', ?, ?, 1, 0, ?, ?)`,
		host.ZoneID, host.Hostname, host.TTL, strconv.Itoa(int(host.MXPreference))+" "+host.MXExchange, now, now)
	if err != nil {
		return err
	}
	recordID, err := result.LastInsertId()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ddns_host_mx_records (hostname_id, record_id) VALUES (?, ?)`, hostID, recordID)
	return err
}

func insertDDNSCNAMERecord(ctx context.Context, tx *sql.Tx, host model.DDNSHost, hostID int64, createdAt time.Time) error {
	var collisions int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = ?`, host.ZoneID, host.CNAMEAlias,
	).Scan(&collisions); err != nil {
		return err
	}
	if collisions != 0 {
		return ErrConflict
	}
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM ddns_hostnames WHERE zone_id = ? AND hostname = ?`, host.ZoneID, host.CNAMEAlias,
	).Scan(&collisions); err != nil {
		return err
	}
	if collisions != 0 {
		return ErrConflict
	}
	now := database.FormatTime(createdAt)
	result, err := tx.ExecContext(ctx,
		`INSERT INTO records (zone_id, name, type, class, ttl, rdata, healthy, disabled, created_at, updated_at)
		 VALUES (?, ?, 'CNAME', 'IN', ?, ?, 1, 0, ?, ?)`,
		host.ZoneID, host.CNAMEAlias, host.TTL, host.Hostname, now, now)
	if err != nil {
		return err
	}
	recordID, err := result.LastInsertId()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO ddns_host_cname_records (hostname_id, alias_hostname, record_id) VALUES (?, ?, ?)`,
		hostID, host.CNAMEAlias, recordID)
	return err
}

// ActiveDDNSParentZone resolves an operator-designated parent zone that is
// currently verified and serving authoritative data.
func (s *Store) ActiveDDNSParentZone(ctx context.Context, name string) (model.Zone, error) {
	var zone model.Zone
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		zone, scanErr = scanZone(row.Scan)
		return scanErr
	}, `SELECT `+zoneColumns+` FROM zones WHERE name = ? AND status = 'active' AND verified_at IS NOT NULL`, name)
	return zone, notFound(err)
}

// CreateDDNSHost stores the host and its one-host update credential atomically.
func (s *Store) CreateDDNSHost(ctx context.Context, host model.DDNSHost, token model.Token, maxPerUser int) (model.DDNSHost, model.Token, error) {
	var hostID int64
	var tokenID int64
	createdAt := now()
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET updated_at = updated_at WHERE id = ?`, host.UserID); err != nil {
			return err
		}
		if maxPerUser > 0 {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM ddns_hostnames WHERE user_id = ?`, host.UserID).Scan(&count); err != nil {
				return err
			}
			if count >= maxPerUser {
				return ErrDDNSHostLimit
			}
		}
		var zoneName string
		if err := tx.QueryRowContext(ctx,
			`SELECT name FROM zones WHERE id = ? AND org_id = ? AND status = 'active' AND verified_at IS NOT NULL`,
			host.ZoneID, host.OrgID).Scan(&zoneName); err != nil {
			return notFound(err)
		}
		fqdn := strings.TrimSuffix(host.Hostname, ".")
		parent := strings.TrimSuffix(zoneName, ".")
		if !strings.HasSuffix(fqdn, "."+parent) {
			return ErrConflict
		}
		if host.CNAMEAlias != "" {
			alias := strings.TrimSuffix(host.CNAMEAlias, ".")
			if alias == fqdn || !strings.HasSuffix(alias, "."+parent) {
				return ErrConflict
			}
		}
		var collisions int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = ?`, host.ZoneID, host.Hostname).Scan(&collisions); err != nil {
			return err
		}
		if collisions > 0 {
			return ErrConflict
		}
		result, err := tx.ExecContext(ctx,
			`INSERT INTO ddns_hostnames (org_id, user_id, zone_id, hostname, last_ipv4,
			 last_ipv6, last_txt, mx_exchange, mx_preference, ttl, parked, parking_page, suspended, last_update_at,
			 expires_at, created_at) VALUES (?, ?, ?, ?, '', '', '', ?, ?, ?, 0, '', 0, NULL, NULL, ?)`,
			host.OrgID, host.UserID, host.ZoneID, host.Hostname, host.MXExchange, host.MXPreference, host.TTL, database.FormatTime(createdAt))
		if err != nil {
			return err
		}
		hostID, err = result.LastInsertId()
		if err != nil {
			return err
		}
		if host.MXExchange != "" {
			if err := insertDDNSMXRecord(ctx, tx, host, hostID, createdAt); err != nil {
				return err
			}
		}
		if host.CNAMEAlias != "" {
			if err := insertDDNSCNAMERecord(ctx, tx, host, hostID, createdAt); err != nil {
				return err
			}
		}
		if host.MXExchange != "" || host.CNAMEAlias != "" {
			if err := appendZoneVersionTx(ctx, tx, host.OrgID, host.ZoneID, host.UserID); err != nil {
				return err
			}
		}
		token.Name = "ddns-host-" + strconv.FormatInt(hostID, 10)
		token.Capability = "ddns:update:" + strconv.FormatInt(hostID, 10)
		token.CreatedAt = createdAt
		result, err = tx.ExecContext(ctx,
			`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix,
			 token_last4, scope, role, org_id, zone_id, capability, expires_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			token.OwnerType, token.OwnerID, token.Name, token.Hash, token.Prefix,
			token.Last4, token.Scope, token.Role, token.OrgID, token.ZoneID,
			token.Capability, nullTime(token.ExpiresAt), database.FormatTime(createdAt))
		if err != nil {
			return err
		}
		tokenID, err = result.LastInsertId()
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE ddns_hostnames SET token_id = ? WHERE id = ? AND org_id = ?`, tokenID, hostID, host.OrgID)
		return err
	})
	if err != nil {
		if isUniqueViolation(err) {
			return model.DDNSHost{}, model.Token{}, ErrConflict
		}
		return model.DDNSHost{}, model.Token{}, err
	}
	host, err = s.DDNSHostByID(ctx, host.OrgID, hostID)
	if err != nil {
		return model.DDNSHost{}, model.Token{}, err
	}
	token.ID = tokenID
	token.CreatedAt = createdAt
	return host, token, nil
}

// ApplyDDNSHostUpdate changes the host's DNS records, metadata, and privacy-
// preserving history in one transaction.
func (s *Store) ApplyDDNSHostUpdate(ctx context.Context, orgID, userID, hostID, actorID int64, ipv4, ipv6, txt, clientIP, protocol string, records []model.Record) (model.DDNSHost, error) {
	changedRecords := false
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		host, err := scanDDNSHost(func(dest ...any) error {
			return tx.QueryRowContext(ctx,
				`SELECT `+ddnsHostColumns+` FROM ddns_hostnames WHERE org_id = ? AND user_id = ? AND id = ?`,
				orgID, userID, hostID).Scan(dest...)
		})
		if err != nil {
			return notFound(err)
		}
		if host.Suspended {
			return ErrDDNSHostSuspended
		}
		now := database.FormatTime(now())
		for _, record := range records {
			if record.OrgID != host.OrgID || record.ZoneID != host.ZoneID || record.Name != host.Hostname ||
				(record.Type != "A" && record.Type != "AAAA" && record.Type != "TXT") {
				return ErrConflict
			}
			var recordID int64
			err := tx.QueryRowContext(ctx,
				`SELECT record_id FROM ddns_host_records WHERE hostname_id = ? AND record_type = ?`,
				hostID, record.Type).Scan(&recordID)
			if errors.Is(err, sql.ErrNoRows) {
				recordID = 0
			} else if err != nil {
				return err
			}
			if record.RData == "" {
				if recordID != 0 {
					if _, err = tx.ExecContext(ctx, `DELETE FROM records WHERE id = ? AND zone_id = ?`, recordID, host.ZoneID); err != nil {
						return err
					}
					changedRecords = true
				}
				continue
			}
			if recordID == 0 {
				var collisions int
				if err := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = ? AND type = ?`,
					host.ZoneID, record.Name, record.Type).Scan(&collisions); err != nil {
					return err
				}
				if collisions > 0 {
					return ErrConflict
				}
				result, err := tx.ExecContext(ctx,
					`INSERT INTO records (zone_id, name, type, class, ttl, rdata, healthy, disabled, created_at, updated_at)
					 VALUES (?, ?, ?, 'IN', ?, ?, 1, 0, ?, ?)`,
					host.ZoneID, record.Name, record.Type, record.TTL, record.RData, now, now)
				if err != nil {
					return err
				}
				recordID, err = result.LastInsertId()
				if err != nil {
					return err
				}
				if _, err = tx.ExecContext(ctx,
					`INSERT INTO ddns_host_records (hostname_id, record_id, record_type) VALUES (?, ?, ?)`,
					hostID, recordID, record.Type); err != nil {
					return err
				}
				changedRecords = true
				continue
			}
			var currentData string
			var currentTTL uint32
			if err := tx.QueryRowContext(ctx, `SELECT rdata, ttl FROM records WHERE id = ? AND zone_id = ?`, recordID, host.ZoneID).Scan(&currentData, &currentTTL); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					if _, err = tx.ExecContext(ctx, `DELETE FROM ddns_host_records WHERE hostname_id = ? AND record_type = ?`, hostID, record.Type); err != nil {
						return err
					}
					recordID = 0
					return ErrConflict
				}
				return err
			}
			if currentData != record.RData || currentTTL != record.TTL {
				if _, err := tx.ExecContext(ctx,
					`UPDATE records SET rdata = ?, ttl = ?, updated_at = ? WHERE id = ? AND zone_id = ?`,
					record.RData, record.TTL, now, recordID, host.ZoneID); err != nil {
					return err
				}
				changedRecords = true
			}
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE ddns_hostnames SET last_ipv4 = ?, last_ipv6 = ?, last_txt = ?, last_update_at = ?
			 WHERE org_id = ? AND user_id = ? AND id = ?`,
			ipv4, ipv6, txt, now, orgID, userID, hostID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO ddns_updates (hostname_id, protocol, client_ip, result, detail, created_at)
			 VALUES (?, ?, ?, 'good', 'address updated', ?)`, hostID, protocol, clientIP, now); err != nil {
			return err
		}
		if changedRecords {
			return appendZoneVersionTx(ctx, tx, orgID, host.ZoneID, actorID)
		}
		return nil
	})
	if err != nil {
		return model.DDNSHost{}, err
	}
	return s.DDNSHostByID(ctx, orgID, hostID)
}

// ListDDNSHosts returns only hosts belonging to the requested organization.
func (s *Store) ListDDNSHosts(ctx context.Context, orgID int64) ([]model.DDNSHost, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+ddnsHostColumns+` FROM ddns_hostnames WHERE org_id = ? ORDER BY hostname, id`, orgID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	hosts := make([]model.DDNSHost, 0)
	for rows.Next() {
		host, scanErr := scanDDNSHost(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		hosts = append(hosts, host)
	}
	return hosts, rows.Err()
}

// ListDDNSHostsPage returns one organization-scoped page and its total.
func (s *Store) ListDDNSHostsPage(ctx context.Context, orgID int64, limit, offset int) ([]model.DDNSHost, int, error) {
	if orgID < 1 || limit < 1 || offset < 0 {
		return nil, 0, errors.New("store: invalid DDNS host page")
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM ddns_hostnames WHERE org_id = ?`, orgID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+ddnsHostColumns+` FROM ddns_hostnames WHERE org_id = ? ORDER BY hostname, id LIMIT ? OFFSET ?`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	hosts := make([]model.DDNSHost, 0, limit)
	for rows.Next() {
		host, scanErr := scanDDNSHost(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		hosts = append(hosts, host)
	}
	return hosts, total, rows.Err()
}

// DDNSHostByID hides hosts outside the organization as missing.
func (s *Store) DDNSHostByID(ctx context.Context, orgID, hostID int64) (model.DDNSHost, error) {
	var host model.DDNSHost
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		host, scanErr = scanDDNSHost(row.Scan)
		return scanErr
	}, `SELECT `+ddnsHostColumns+` FROM ddns_hostnames WHERE org_id = ? AND id = ?`, orgID, hostID)
	return host, notFound(err)
}

// DDNSHostByOwner hides hosts owned by another user as missing.
func (s *Store) DDNSHostByOwner(ctx context.Context, userID, hostID int64) (model.DDNSHost, error) {
	var host model.DDNSHost
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		host, scanErr = scanDDNSHost(row.Scan)
		return scanErr
	}, `SELECT `+ddnsHostColumns+` FROM ddns_hostnames WHERE user_id = ? AND id = ?`, userID, hostID)
	return host, notFound(err)
}

// DDNSHostByHostname reads a registered host for public host dispatch.
func (s *Store) DDNSHostByHostname(ctx context.Context, hostname string) (model.DDNSHost, error) {
	var host model.DDNSHost
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		host, scanErr = scanDDNSHost(row.Scan)
		return scanErr
	}, `SELECT `+ddnsHostColumns+` FROM ddns_hostnames WHERE hostname = ?`, hostname)
	return host, notFound(err)
}

// UpdateDDNSHostSettings changes the fields exposed for organization editing.
func (s *Store) UpdateDDNSHostSettings(ctx context.Context, orgID, hostID int64, parked bool, parkingPage, mxExchange, cnameAlias string, mxPreference uint16, actorID int64) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var zoneID int64
		var hostname string
		var ttl uint32
		var oldExchange string
		var oldCNAMEAlias string
		var oldPreference uint16
		if err := tx.QueryRowContext(ctx,
			`SELECT zone_id, hostname, ttl, mx_exchange, mx_preference,
			 COALESCE((SELECT alias_hostname FROM ddns_host_cname_records WHERE hostname_id = ddns_hostnames.id), '')
			 FROM ddns_hostnames WHERE org_id = ? AND id = ?`, orgID, hostID,
		).Scan(&zoneID, &hostname, &ttl, &oldExchange, &oldPreference, &oldCNAMEAlias); err != nil {
			return notFound(err)
		}
		changedMX := oldExchange != mxExchange || oldPreference != mxPreference
		changedCNAME := oldCNAMEAlias != cnameAlias
		if changedMX {
			var recordID int64
			err := tx.QueryRowContext(ctx, `SELECT record_id FROM ddns_host_mx_records WHERE hostname_id = ?`, hostID).Scan(&recordID)
			if errors.Is(err, sql.ErrNoRows) {
				recordID = 0
			} else if err != nil {
				return err
			}
			now := database.FormatTime(now())
			if mxExchange == "" {
				if recordID != 0 {
					if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE id = ? AND zone_id = ?`, recordID, zoneID); err != nil {
						return err
					}
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM ddns_host_mx_records WHERE hostname_id = ?`, hostID); err != nil {
					return err
				}
			} else if recordID != 0 {
				if _, err := tx.ExecContext(ctx,
					`UPDATE records SET rdata = ?, ttl = ?, updated_at = ? WHERE id = ? AND zone_id = ?`,
					strconv.Itoa(int(mxPreference))+" "+mxExchange, ttl, now, recordID, zoneID); err != nil {
					return err
				}
			} else {
				var collisions int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = ? AND type = 'MX'`, zoneID, hostname).Scan(&collisions); err != nil {
					return err
				}
				if collisions != 0 {
					return ErrConflict
				}
				result, err := tx.ExecContext(ctx,
					`INSERT INTO records (zone_id, name, type, class, ttl, rdata, healthy, disabled, created_at, updated_at)
					 VALUES (?, ?, 'MX', 'IN', ?, ?, 1, 0, ?, ?)`, zoneID, hostname, ttl, strconv.Itoa(int(mxPreference))+" "+mxExchange, now, now)
				if err != nil {
					return err
				}
				recordID, err = result.LastInsertId()
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO ddns_host_mx_records (hostname_id, record_id) VALUES (?, ?)`, hostID, recordID); err != nil {
					return err
				}
			}
		}
		if changedCNAME {
			var recordID int64
			err := tx.QueryRowContext(ctx,
				`SELECT record_id FROM ddns_host_cname_records WHERE hostname_id = ?`, hostID,
			).Scan(&recordID)
			if errors.Is(err, sql.ErrNoRows) {
				recordID = 0
			} else if err != nil {
				return err
			}
			now := database.FormatTime(now())
			if cnameAlias == "" {
				if recordID != 0 {
					if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE id = ? AND zone_id = ?`, recordID, zoneID); err != nil {
						return err
					}
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM ddns_host_cname_records WHERE hostname_id = ?`, hostID); err != nil {
					return err
				}
			} else {
				var zoneName string
				if err := tx.QueryRowContext(ctx, `SELECT name FROM zones WHERE id = ? AND org_id = ?`, zoneID, orgID).Scan(&zoneName); err != nil {
					return notFound(err)
				}
				aliasName := strings.TrimSuffix(cnameAlias, ".")
				parentName := strings.TrimSuffix(zoneName, ".")
				if aliasName == strings.TrimSuffix(hostname, ".") || !strings.HasSuffix(aliasName, "."+parentName) {
					return ErrConflict
				}
				var collisions int
				if err := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = ?`, zoneID, cnameAlias,
				).Scan(&collisions); err != nil {
					return err
				}
				if collisions != 0 {
					return ErrConflict
				}
				if err := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM ddns_hostnames WHERE zone_id = ? AND hostname = ? AND id <> ?`, zoneID, cnameAlias, hostID,
				).Scan(&collisions); err != nil {
					return err
				}
				if collisions != 0 {
					return ErrConflict
				}
				if recordID == 0 {
					result, err := tx.ExecContext(ctx,
						`INSERT INTO records (zone_id, name, type, class, ttl, rdata, healthy, disabled, created_at, updated_at)
						 VALUES (?, ?, 'CNAME', 'IN', ?, ?, 1, 0, ?, ?)`, zoneID, cnameAlias, ttl, hostname, now, now)
					if err != nil {
						return err
					}
					recordID, err = result.LastInsertId()
					if err != nil {
						return err
					}
					if _, err := tx.ExecContext(ctx,
						`INSERT INTO ddns_host_cname_records (hostname_id, alias_hostname, record_id) VALUES (?, ?, ?)`, hostID, cnameAlias, recordID,
					); err != nil {
						return err
					}
				} else {
					result, err := tx.ExecContext(ctx,
						`UPDATE records SET name = ?, rdata = ?, ttl = ?, updated_at = ? WHERE id = ? AND zone_id = ?`,
						cnameAlias, hostname, ttl, now, recordID, zoneID)
					if err := affected(result, err); err != nil {
						return err
					}
					if _, err := tx.ExecContext(ctx,
						`UPDATE ddns_host_cname_records SET alias_hostname = ? WHERE hostname_id = ?`, cnameAlias, hostID,
					); err != nil {
						return err
					}
				}
			}
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE ddns_hostnames SET parked = ?, parking_page = ?, mx_exchange = ?, mx_preference = ? WHERE org_id = ? AND id = ?`,
			boolInt(parked), parkingPage, mxExchange, mxPreference, orgID, hostID); err != nil {
			return err
		}
		if changedMX || changedCNAME {
			return appendZoneVersionTx(ctx, tx, orgID, zoneID, actorID)
		}
		return nil
	})
}

// DeleteDDNSHost removes one host, its update credential, and its managed records.
func (s *Store) DeleteDDNSHost(ctx context.Context, orgID, hostID, actorID int64) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var zoneID int64
		var tokenID sql.NullInt64
		if err := tx.QueryRowContext(ctx,
			`SELECT zone_id, token_id FROM ddns_hostnames WHERE org_id = ? AND id = ?`, orgID, hostID,
		).Scan(&zoneID, &tokenID); err != nil {
			return notFound(err)
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT record_id FROM ddns_host_records WHERE hostname_id = ?
			 UNION SELECT record_id FROM ddns_host_mx_records WHERE hostname_id = ?
			 UNION SELECT record_id FROM ddns_host_cname_records WHERE hostname_id = ?`, hostID, hostID, hostID)
		if err != nil {
			return err
		}
		var recordIDs []int64
		for rows.Next() {
			var recordID int64
			if err := rows.Scan(&recordID); err != nil {
				_ = rows.Close()
				return err
			}
			recordIDs = append(recordIDs, recordID)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, recordID := range recordIDs {
			if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE id = ? AND zone_id = ?`, recordID, zoneID); err != nil {
				return err
			}
		}
		if tokenID.Valid {
			if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE id = ?`, tokenID.Int64); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM ddns_hostnames WHERE org_id = ? AND id = ?`, orgID, hostID)
		if err := affected(result, err); err != nil {
			return err
		}
		if len(recordIDs) > 0 {
			return appendZoneVersionTx(ctx, tx, orgID, zoneID, actorID)
		}
		return nil
	})
}

// ListDDNSUpdates returns recent update history for one organization-owned host.
func (s *Store) ListDDNSUpdates(ctx context.Context, orgID, hostID int64) ([]model.DDNSUpdate, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT u.id, u.hostname_id, u.protocol, u.client_ip, u.result, u.detail, u.created_at
		 FROM ddns_updates u JOIN ddns_hostnames h ON h.id = u.hostname_id
		 WHERE h.org_id = ? AND h.id = ? ORDER BY u.created_at DESC, u.id DESC LIMIT 100`, orgID, hostID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	updates := make([]model.DDNSUpdate, 0)
	for rows.Next() {
		var update model.DDNSUpdate
		var created any
		if err := rows.Scan(&update.ID, &update.HostnameID, &update.Protocol, &update.ClientIP,
			&update.Result, &update.Detail, &created); err != nil {
			return nil, err
		}
		update.CreatedAt = database.ScanTime(created)
		updates = append(updates, update)
	}
	return updates, rows.Err()
}
