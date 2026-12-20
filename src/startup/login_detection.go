package startup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
)

const (
	bruteForceAttemptThreshold  = 10
	bruteForceWindow            = 5 * time.Minute
	credentialStuffingThreshold = 50
	credentialStuffingWindow    = 10 * time.Minute
)

func (s *Server) beginLoginAttempt(ctx context.Context, ip, identifier string) (func(middleware.LoginAttemptOutcome) error, error) {
	if s.ServerDB == nil {
		return nil, errors.New("login detection: server database is unavailable")
	}
	address, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || address.Zone() != "" {
		return func(middleware.LoginAttemptOutcome) error { return nil }, nil
	}
	ip = address.Unmap().String()
	if s.allowlistLookup != nil && s.allowlistLookup.Contains(ip) {
		return func(middleware.LoginAttemptOutcome) error { return nil }, nil
	}
	id, err := security.GenerateSecret()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	identifierHash := ""
	if normalized := strings.ToLower(strings.TrimSpace(identifier)); normalized != "" {
		identifierHash = security.HashToken(normalized)
	}
	if _, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
		`INSERT INTO failed_login_attempts (id, ip_address, identifier_hash, created_at) VALUES (?, ?, ?, ?)`,
		id, ip, identifierHash, database.FormatTime(now)); err != nil {
		return nil, fmt.Errorf("login detection: begin attempt: %w", err)
	}
	return func(outcome middleware.LoginAttemptOutcome) error {
		if outcome != middleware.LoginAttemptFailed {
			_, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
				`DELETE FROM failed_login_attempts WHERE id = ? AND failed_at IS NULL`, id)
			return err
		}
		return s.finishLoginAttempt(ctx, id, ip, now)
	}, nil
}

func (s *Server) loginAttemptThrottle(ctx context.Context, ip string) (time.Duration, error) {
	var expiresRaw any
	err := database.QueryRowContext(ctx, s.ServerDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&expiresRaw)
	}, `SELECT expires_at FROM login_throttles WHERE ip_address = ?`, ip)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return time.Until(database.ScanTime(expiresRaw)), nil
}

func (s *Server) finishLoginAttempt(ctx context.Context, id, ip string, at time.Time) error {
	cidr := netip.PrefixFrom(netip.MustParseAddr(ip), netip.MustParseAddr(ip).BitLen()).String()
	nowText := database.FormatTime(at)
	var events []loginDetectionEvent
	err := database.WithTransaction(ctx, s.ServerDB, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE failed_login_attempts SET failed_at = ? WHERE id = ? AND failed_at IS NULL`, nowText, id)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil || updated == 0 {
			return err
		}

		var bruteCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM failed_login_attempts WHERE ip_address = ? AND failed_at >= ?`,
			ip, database.FormatTime(at.Add(-bruteForceWindow))).Scan(&bruteCount); err != nil {
			return err
		}
		var stuffingCount, accountCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*), COUNT(DISTINCT identifier_hash) FROM failed_login_attempts
			 WHERE ip_address = ? AND identifier_hash <> '' AND failed_at >= ?`,
			ip, database.FormatTime(at.Add(-credentialStuffingWindow))).Scan(&stuffingCount, &accountCount); err != nil {
			return err
		}

		bruteDetected, err := wasLoginDetectionRecorded(ctx, tx, ip, "brute_force", at.Add(-bruteForceWindow))
		if err != nil {
			return err
		}
		if bruteCount >= bruteForceAttemptThreshold && !bruteDetected {
			if err := recordLoginDetection(ctx, tx, ip, "brute_force", at); err != nil {
				return err
			}
			events = append(events, loginDetectionEvent{name: "security.breach_detected", details: map[string]any{"detection_type": "brute_force", "severity": "medium", "ip": ip, "attempt_count": bruteCount, "window": "5m"}})
		}
		blockAction := loginBlockAction{}
		if bruteCount >= bruteForceAttemptThreshold {
			blockAction, err = s.autoBlockBruteForce(ctx, tx, cidr, ip, at)
			if err != nil {
				return err
			}
			if blockAction.created {
				events = append(events,
					loginDetectionEvent{name: "security.breach_auto_action", details: map[string]any{"action_type": "block_ip", "target": ip, "reason": "brute_force", "duration": blockAction.duration.String()}},
					loginDetectionEvent{name: "security.ip_blocked", details: map[string]any{"ip": ip, "cidr": cidr, "reason": "brute_force", "duration": blockAction.duration.String(), "offense_count": blockAction.offense, "auto_blocked": true, "attempt_count": bruteCount}},
					loginDetectionEvent{name: "security.threat_blocked", details: map[string]any{"threat_type": "brute_force", "source_ip": ip, "target": ip}},
				)
				if blockAction.repeatAlert {
					events = append(events, loginDetectionEvent{name: "security.breach_detected", details: map[string]any{"detection_type": "repeat_ip_offender", "severity": "high", "ip": ip, "offense_count": blockAction.offense}})
				}
			}
		}
		if stuffingCount >= credentialStuffingThreshold && accountCount >= 2 {
			stuffingDetected, err := wasLoginDetectionRecorded(ctx, tx, ip, "credential_stuffing", at.Add(-credentialStuffingWindow))
			if err != nil {
				return err
			}
			if !stuffingDetected {
				if err := recordLoginDetection(ctx, tx, ip, "credential_stuffing", at); err != nil {
					return err
				}
				if err := s.applyCredentialStuffingThrottle(ctx, tx, ip, at); err != nil {
					return err
				}
				events = append(events,
					loginDetectionEvent{name: "security.breach_detected", details: map[string]any{"detection_type": "credential_stuffing", "severity": "high", "source_ip": ip, "attempt_count": stuffingCount, "account_count": accountCount, "window": "10m"}},
					loginDetectionEvent{name: "security.breach_auto_action", details: map[string]any{"action_type": "rate_limit", "target": ip, "reason": "credential_stuffing"}},
				)
			}
		}
		for _, event := range events {
			if err := insertLoginDetectionAudit(ctx, tx, event, ip, at); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("login detection: finish attempt: %w", err)
	}
	if len(events) > 0 {
		entries, err := loadIPBlockEntries(ctx, s.ServerDB)
		if err != nil {
			return fmt.Errorf("login detection: reload IP blocks: %w", err)
		}
		if s.ipBlockLookup != nil {
			if err := s.ipBlockLookup.Load(entries); err != nil {
				return fmt.Errorf("login detection: compile IP blocks: %w", err)
			}
		}
		for _, event := range events {
			if notifier, ok := s.adminNotifier.(interface {
				NotifySecurityAlert(context.Context, string, map[string]any)
			}); event.name == "security.breach_detected" && ok {
				detection, _ := event.details["detection_type"].(string)
				notifier.NotifySecurityAlert(ctx, detection, event.details)
			}
			attrs := make([]slog.Attr, 0, len(event.details))
			for key, value := range event.details {
				attrs = append(attrs, slog.Any(key, value))
			}
			if s.Log != nil {
				s.Log.Security(event.name, attrs...)
			}
		}
	}
	return nil
}

type loginDetectionEvent struct {
	name    string
	details map[string]any
}

type loginBlockAction struct {
	created     bool
	repeatAlert bool
	offense     int
	duration    time.Duration
}

func wasLoginDetectionRecorded(ctx context.Context, tx *sql.Tx, ip, detection string, cutoff time.Time) (bool, error) {
	var count int
	err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM login_detection_events WHERE ip_address = ? AND detection_type = ? AND detected_at >= ?`,
		ip, detection, database.FormatTime(cutoff)).Scan(&count)
	return count > 0, err
}

func recordLoginDetection(ctx context.Context, tx *sql.Tx, ip, detection string, at time.Time) error {
	id, err := security.GenerateSecret()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO login_detection_events (id, ip_address, detection_type, detected_at) VALUES (?, ?, ?, ?)`,
		id, ip, detection, database.FormatTime(at))
	return err
}

func (s *Server) applyCredentialStuffingThrottle(ctx context.Context, tx *sql.Tx, ip string, at time.Time) error {
	var firstRaw any
	if err := tx.QueryRowContext(ctx,
		`SELECT MIN(failed_at) FROM failed_login_attempts WHERE ip_address = ? AND identifier_hash <> '' AND failed_at >= ?`,
		ip, database.FormatTime(at.Add(-credentialStuffingWindow))).Scan(&firstRaw); err != nil {
		return err
	}
	expires := database.ScanTime(firstRaw).Add(credentialStuffingWindow)
	if !expires.After(at) {
		return nil
	}
	var currentRaw any
	err := tx.QueryRowContext(ctx, `SELECT expires_at FROM login_throttles WHERE ip_address = ?`, ip).Scan(&currentRaw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if oldExpiry := database.ScanTime(currentRaw); oldExpiry.After(expires) {
		expires = oldExpiry
	}
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.ExecContext(ctx, `INSERT INTO login_throttles (ip_address, expires_at, updated_at) VALUES (?, ?, ?)`, ip, database.FormatTime(expires), database.FormatTime(at))
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE login_throttles SET expires_at = ?, updated_at = ? WHERE ip_address = ?`, database.FormatTime(expires), database.FormatTime(at), ip)
	return err
}

func (s *Server) autoBlockBruteForce(ctx context.Context, tx *sql.Tx, cidr, ip string, at time.Time) (loginBlockAction, error) {
	if !s.Config.Server.Security.IPBlock.Enabled || s.allowlistLookup != nil && s.allowlistLookup.Contains(ip) {
		return loginBlockAction{}, nil
	}
	now := database.FormatTime(at)
	var activeSource string
	err := tx.QueryRowContext(ctx, `SELECT source FROM ip_blocks WHERE cidr = ? AND (expires_at IS NULL OR expires_at > ?)`, cidr, now).Scan(&activeSource)
	if err == nil {
		return loginBlockAction{}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return loginBlockAction{}, err
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO ip_block_history (cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at)
		 SELECT cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at FROM ip_blocks
		 WHERE cidr = ? AND expires_at IS NOT NULL AND expires_at <= ?`, cidr, now); err != nil {
		return loginBlockAction{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM ip_blocks WHERE cidr = ? AND expires_at IS NOT NULL AND expires_at <= ?`, cidr, now); err != nil {
		return loginBlockAction{}, err
	}

	within24, within7, err := priorAutomaticBlocks(ctx, tx, cidr, at)
	if err != nil {
		return loginBlockAction{}, err
	}
	offense := within7 + 1
	duration := s.Config.Server.Security.IPBlock.FirstDuration.Duration()
	typeName := "temporary"
	if s.Config.Server.Security.IPBlock.Escalation {
		switch {
		case within7 >= 3:
			duration = min(7*24*time.Hour, s.Config.Server.Security.IPBlock.MaxDuration.Duration())
			typeName = "extended"
		case within24 >= 2:
			duration = min(24*time.Hour, s.Config.Server.Security.IPBlock.MaxDuration.Duration())
			typeName = "extended"
		case within24 >= 1:
			duration = min(4*time.Hour, s.Config.Server.Security.IPBlock.MaxDuration.Duration())
			typeName = "extended"
		}
	}
	if duration <= 0 {
		return loginBlockAction{}, errors.New("configured IP block duration must be positive")
	}
	expires := database.FormatTime(at.Add(duration))
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO ip_blocks (cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at)
		 VALUES (?, 'brute_force', 'auto', ?, ?, '', ?, ?)`,
		cidr, typeName, offense, now, expires); err != nil {
		return loginBlockAction{}, err
	}
	return loginBlockAction{created: true, repeatAlert: offense >= 4, offense: offense, duration: duration}, nil
}

func priorAutomaticBlocks(ctx context.Context, tx *sql.Tx, cidr string, at time.Time) (int, int, error) {
	count := func(cutoff time.Time) (int, error) {
		var n int
		err := tx.QueryRowContext(ctx,
			`SELECT (SELECT COUNT(*) FROM ip_block_history WHERE cidr = ? AND source = 'auto' AND created_at >= ?)
			 + (SELECT COUNT(*) FROM ip_blocks WHERE cidr = ? AND source = 'auto' AND created_at >= ?)`,
			cidr, database.FormatTime(cutoff), cidr, database.FormatTime(cutoff)).Scan(&n)
		return n, err
	}
	within24, err := count(at.Add(-24 * time.Hour))
	if err != nil {
		return 0, 0, err
	}
	within7, err := count(at.Add(-7 * 24 * time.Hour))
	return within24, within7, err
}

func insertLoginDetectionAudit(ctx context.Context, tx *sql.Tx, event loginDetectionEvent, ip string, at time.Time) error {
	encoded, err := json.Marshal(event.details)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO audit_log (event, actor_type, actor_id, target_type, target_id, ip_address, details, created_at)
		 VALUES (?, 'system', '', 'ip', ?, ?, ?, ?)`, event.name, ip, ip, string(encoded), database.FormatTime(at))
	return err
}
