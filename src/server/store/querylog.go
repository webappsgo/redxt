package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/webappsgo/redxt/src/database"
	dnsdata "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/server/model"
)

var errInvalidDNSQueryEvent = errors.New("store: invalid DNS query event")

const maxDNSQueryAnswerJSON = 1 << 20

// QueryLogFilter contains the bounded filters available to organization
// members reading one of their own zones' query summaries.
type QueryLogFilter struct {
	QName     string
	QType     string
	RCode     string
	Transport string
	Since     *time.Time
	Until     *time.Time
	Limit     int
	Offset    int
}

// RecordDNSQuery stores one already-anonymized DNS response with the
// retention deadline selected by the caller's active policy.
func (s *Store) RecordDNSQuery(ctx context.Context, event dnsdata.QueryAuditEvent, retention time.Duration) error {
	prefix, err := netip.ParsePrefix(event.ClientIP)
	if err != nil || !prefix.IsValid() || prefix != prefix.Masked() ||
		(prefix.Addr().Is4() && prefix.Bits() != 24) || (prefix.Addr().Is6() && prefix.Bits() != 56) {
		return errInvalidDNSQueryEvent
	}
	if s == nil || s.db == nil || retention <= 0 || event.QName == "" || event.QType == "" || event.RCode == "" {
		return errInvalidDNSQueryEvent
	}
	answerJSON, err := json.Marshal(event.Answer)
	if err != nil || len(answerJSON) > maxDNSQueryAnswerJSON {
		return errInvalidDNSQueryEvent
	}
	var orgID, zoneID any
	if event.OrgID > 0 && event.ZoneID > 0 {
		orgID, zoneID = event.OrgID, event.ZoneID
	}
	created := time.Now().UTC()
	_, err = database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO query_logs (org_id, zone_id, client_ip, transport, qname, qtype, qclass, rcode,
		 answer_count, answer_json, policy_hit, latency_us, created_at, retention_until)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		orgID, zoneID, event.ClientIP, event.Transport, event.QName, event.QType, event.QClass,
		event.RCode, event.AnswerCount, string(answerJSON), event.PolicyHit, event.LatencyUS, database.FormatTime(created),
		database.FormatTime(created.Add(retention)))
	return err
}

// ListZoneQueryLogs returns only unexpired rows belonging to the requested
// organization and zone. Stored client addresses are already anonymized.
func (s *Store) ListZoneQueryLogs(ctx context.Context, orgID, zoneID int64, filter QueryLogFilter) ([]model.QueryLog, int, error) {
	if orgID < 1 || zoneID < 1 {
		return nil, 0, ErrNotFound
	}
	if filter.Limit <= 0 || filter.Limit > 250 {
		filter.Limit = 250
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	query := `FROM query_logs WHERE org_id = ? AND zone_id = ? AND retention_until > CURRENT_TIMESTAMP`
	args := []any{orgID, zoneID}
	if filter.QName != "" {
		query += ` AND qname = ?`
		args = append(args, filter.QName)
	}
	if filter.QType != "" {
		query += ` AND qtype = ?`
		args = append(args, filter.QType)
	}
	if filter.RCode != "" {
		query += ` AND rcode = ?`
		args = append(args, filter.RCode)
	}
	if filter.Transport != "" {
		query += ` AND transport = ?`
		args = append(args, filter.Transport)
	}
	if filter.Since != nil {
		query += ` AND created_at >= ?`
		args = append(args, database.FormatTime(filter.Since.UTC()))
	}
	if filter.Until != nil {
		query += ` AND created_at < ?`
		args = append(args, database.FormatTime(filter.Until.UTC()))
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutReport, func(row *sql.Row) error {
		return row.Scan(&total)
	}, `SELECT COUNT(*) `+query, args...); err != nil {
		return nil, 0, err
	}
	query = `SELECT id, zone_id, client_ip, transport, qname, qtype, rcode,
		answer_count, answer_json, policy_hit, dnssec_status, cache_hit, latency_us, created_at ` + query
	query += ` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, filter.Limit, filter.Offset)
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutReport, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]model.QueryLog, 0)
	for rows.Next() {
		var item model.QueryLog
		var cacheHit int
		var createdAt any
		var answerJSON string
		if err := rows.Scan(&item.ID, &item.ZoneID, &item.ClientIP, &item.Transport, &item.QName,
			&item.QType, &item.RCode, &item.AnswerCount, &answerJSON, &item.PolicyHit, &item.DNSSECStatus,
			&cacheHit, &item.LatencyUS, &createdAt); err != nil {
			return nil, 0, err
		}
		if err := json.Unmarshal([]byte(answerJSON), &item.Answer); err != nil {
			return nil, 0, err
		}
		if item.Answer == nil {
			item.Answer = []string{}
		}
		item.CacheHit = cacheHit != 0
		item.CreatedAt = database.ScanTime(createdAt)
		items = append(items, item)
	}
	return items, total, rows.Err()
}

// OrganizationQueryAnalytics summarizes only retained rows owned by the
// requested organization and optional time window.
func (s *Store) OrganizationQueryAnalytics(ctx context.Context, orgID int64, since, until *time.Time) (model.OrgQueryAnalytics, error) {
	if orgID < 1 {
		return model.OrgQueryAnalytics{}, ErrNotFound
	}
	query := `SELECT COUNT(*), COALESCE(AVG(latency_us), 0)
		FROM query_logs WHERE org_id = ? AND zone_id IS NOT NULL AND retention_until > CURRENT_TIMESTAMP`
	args := []any{orgID}
	if since != nil {
		query += ` AND created_at >= ?`
		args = append(args, database.FormatTime(since.UTC()))
	}
	if until != nil {
		query += ` AND created_at < ?`
		args = append(args, database.FormatTime(until.UTC()))
	}
	var result model.OrgQueryAnalytics
	err := database.QueryRowContext(ctx, s.db, database.TimeoutReport, func(row *sql.Row) error {
		return row.Scan(&result.QueryCount, &result.AverageLatencyUS)
	}, query, args...)
	if err != nil {
		return model.OrgQueryAnalytics{}, err
	}
	return result, nil
}
