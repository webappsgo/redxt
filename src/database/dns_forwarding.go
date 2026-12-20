package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// DNSForwarderChoice is one configured upstream in a conditional rule.
type DNSForwarderChoice struct {
	Profile   string
	Transport string
	Endpoint  string
}

// DNSConditionalForwarder stores one query matcher and its upstream pair.
type DNSConditionalForwarder struct {
	ID         int64
	MatchType  string
	MatchValue string
	Enabled    bool
	Primary    DNSForwarderChoice
	Secondary  DNSForwarderChoice
}

// ListDNSConditionalForwarders returns instance-wide forwarding overrides in
// stable ID order. Custom endpoints are stored in each forwarder's addresses.
func ListDNSConditionalForwarders(ctx context.Context, db *DB) ([]DNSConditionalForwarder, error) {
	if db == nil {
		return nil, errors.New("database: conditional DNS forwarding requires an open server database")
	}
	rows, cancel, err := QueryContext(ctx, db, TimeoutComplex, `
		SELECT cf.id, cf.match_type, cf.match_value, cf.enabled,
		       p.profile, p.transport, p.addresses,
		       s.profile, s.transport, s.addresses
		FROM conditional_forwards cf
	LEFT JOIN forwarders p ON p.id = cf.primary_id
	LEFT JOIN forwarders s ON s.id = cf.secondary_id
	ORDER BY cf.id`)
	if err != nil {
		return nil, fmt.Errorf("database: list conditional DNS forwarders: %w", err)
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var result []DNSConditionalForwarder
	for rows.Next() {
		var rule DNSConditionalForwarder
		var enabled int
		var primaryProfile, primaryTransport, primaryAddresses sql.NullString
		var secondaryProfile, secondaryTransport, secondaryAddresses sql.NullString
		if err := rows.Scan(&rule.ID, &rule.MatchType, &rule.MatchValue, &enabled,
			&primaryProfile, &primaryTransport, &primaryAddresses,
			&secondaryProfile, &secondaryTransport, &secondaryAddresses); err != nil {
			return nil, fmt.Errorf("database: scan conditional DNS forwarder: %w", err)
		}
		rule.Enabled = enabled != 0
		var decodeErr error
		if rule.Primary, decodeErr = scanDNSForwarderChoice(primaryProfile, primaryTransport, primaryAddresses); decodeErr != nil {
			return nil, decodeErr
		}
		if rule.Secondary, decodeErr = scanDNSForwarderChoice(secondaryProfile, secondaryTransport, secondaryAddresses); decodeErr != nil {
			return nil, decodeErr
		}
		result = append(result, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: iterate conditional DNS forwarders: %w", err)
	}
	if result == nil {
		result = []DNSConditionalForwarder{}
	}
	return result, nil
}

func scanDNSForwarderChoice(profile, transport, encodedAddresses sql.NullString) (DNSForwarderChoice, error) {
	choice := DNSForwarderChoice{Profile: profile.String, Transport: transport.String}
	if !encodedAddresses.Valid || encodedAddresses.String == "" {
		return choice, nil
	}
	var addresses []string
	if err := json.Unmarshal([]byte(encodedAddresses.String), &addresses); err != nil {
		return DNSForwarderChoice{}, errors.New("database: stored conditional DNS forwarder endpoint is invalid")
	}
	if len(addresses) > 0 {
		choice.Endpoint = addresses[0]
	}
	return choice, nil
}

// ReplaceDNSConditionalForwarders transactionally replaces the instance-wide
// forwarding rules and their private upstream rows.
func ReplaceDNSConditionalForwarders(ctx context.Context, db *DB, rules []DNSConditionalForwarder) error {
	if db == nil {
		return errors.New("database: conditional DNS forwarding requires an open server database")
	}
	for _, rule := range rules {
		if strings.TrimSpace(rule.MatchType) == "" || strings.TrimSpace(rule.MatchValue) == "" ||
			!validDNSForwarderChoice(rule.Primary) || !validDNSForwarderChoice(rule.Secondary) {
			return errors.New("database: conditional DNS forwarder is incomplete")
		}
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		return replaceDNSConditionalForwardersTx(ctx, tx, rules)
	})
}

func replaceDNSConditionalForwardersTx(ctx context.Context, tx *sql.Tx, rules []DNSConditionalForwarder) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, primary_id, secondary_id FROM conditional_forwards`)
	if err != nil {
		return fmt.Errorf("database: read existing conditional DNS forwarders: %w", err)
	}
	type oldForwarderPair struct {
		ruleID      int64
		primaryID   sql.NullInt64
		secondaryID sql.NullInt64
	}
	var oldPairs []oldForwarderPair
	for rows.Next() {
		var pair oldForwarderPair
		if err := rows.Scan(&pair.ruleID, &pair.primaryID, &pair.secondaryID); err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: scan existing conditional DNS forwarders: %w", err)
		}
		oldPairs = append(oldPairs, pair)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("database: iterate existing conditional DNS forwarders: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("database: close existing conditional DNS forwarders: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM conditional_forwards`); err != nil {
		return fmt.Errorf("database: replace conditional DNS forwarders: %w", err)
	}
	for _, pair := range oldPairs {
		if pair.primaryID.Valid {
			if _, err := tx.ExecContext(ctx, `DELETE FROM forwarders WHERE id = ? AND name = ?`, pair.primaryID.Int64, conditionalForwarderName(pair.ruleID, "primary")); err != nil {
				return fmt.Errorf("database: remove prior conditional DNS primary: %w", err)
			}
		}
		if pair.secondaryID.Valid {
			if _, err := tx.ExecContext(ctx, `DELETE FROM forwarders WHERE id = ? AND name = ?`, pair.secondaryID.Int64, conditionalForwarderName(pair.ruleID, "secondary")); err != nil {
				return fmt.Errorf("database: remove prior conditional DNS secondary: %w", err)
			}
		}
	}
	for _, rule := range rules {
		result, err := tx.ExecContext(ctx,
			`INSERT INTO conditional_forwards (match_type, match_value, enabled) VALUES (?, ?, ?)`,
			rule.MatchType, rule.MatchValue, boolInt(rule.Enabled))
		if err != nil {
			return fmt.Errorf("database: insert conditional DNS forwarder rule: %w", err)
		}
		ruleID, err := result.LastInsertId()
		if err != nil {
			return fmt.Errorf("database: identify conditional DNS forwarder rule: %w", err)
		}
		primaryID, err := insertConditionalDNSForwarder(ctx, tx, ruleID, "primary", rule.Primary)
		if err != nil {
			return err
		}
		secondaryID, err := insertConditionalDNSForwarder(ctx, tx, ruleID, "secondary", rule.Secondary)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE conditional_forwards SET primary_id = ?, secondary_id = ? WHERE id = ?`, primaryID, secondaryID, ruleID); err != nil {
			return fmt.Errorf("database: attach conditional DNS forwarder pair: %w", err)
		}
	}
	return nil
}

func validDNSForwarderChoice(choice DNSForwarderChoice) bool {
	return strings.TrimSpace(choice.Profile) != "" && strings.TrimSpace(choice.Transport) != ""
}

func insertConditionalDNSForwarder(ctx context.Context, tx *sql.Tx, ruleID int64, role string, choice DNSForwarderChoice) (int64, error) {
	addresses := "[]"
	if strings.TrimSpace(choice.Endpoint) != "" {
		encoded, err := json.Marshal([]string{strings.TrimSpace(choice.Endpoint)})
		if err != nil {
			return 0, fmt.Errorf("database: encode conditional DNS forwarder endpoint: %w", err)
		}
		addresses = string(encoded)
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO forwarders (name, profile, role, transport, addresses) VALUES (?, ?, 'none', ?, ?)`,
		conditionalForwarderName(ruleID, role), choice.Profile, choice.Transport, addresses)
	if err != nil {
		return 0, fmt.Errorf("database: insert conditional DNS forwarder endpoint: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("database: identify conditional DNS forwarder endpoint: %w", err)
	}
	return id, nil
}

func conditionalForwarderName(ruleID int64, role string) string {
	return fmt.Sprintf("conditional-forward-%d-%s", ruleID, role)
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
