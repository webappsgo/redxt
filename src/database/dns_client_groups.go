package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// DNSClientGroupForwarder stores a client's upstream override alongside the
// existing client-group policy row.
type DNSClientGroupForwarder struct {
	ID         int64
	Name       string
	MatchType  string
	MatchValue string
	Enabled    bool
	Primary    DNSForwarderChoice
	Secondary  DNSForwarderChoice
}

type dnsClientGroupForwarderPair struct {
	Primary   DNSForwarderChoice `json:"primary"`
	Secondary DNSForwarderChoice `json:"secondary"`
}

// ListDNSClientGroupForwarders returns client-group upstream overrides in ID
// order without exposing unrelated filtering policy fields.
func ListDNSClientGroupForwarders(ctx context.Context, db *DB) ([]DNSClientGroupForwarder, error) {
	if db == nil {
		return nil, errors.New("database: client-group forwarding requires an open server database")
	}
	rows, cancel, err := QueryContext(ctx, db, TimeoutComplex, `
		SELECT id, name, match_type, match_value, enabled, forwarder_pair
		FROM client_groups WHERE forwarder_pair <> '' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("database: list client-group forwarders: %w", err)
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var result []DNSClientGroupForwarder
	for rows.Next() {
		var group DNSClientGroupForwarder
		var enabled int
		var encoded string
		if err := rows.Scan(&group.ID, &group.Name, &group.MatchType, &group.MatchValue, &enabled, &encoded); err != nil {
			return nil, fmt.Errorf("database: scan client-group forwarder: %w", err)
		}
		group.Enabled = enabled != 0
		var pair dnsClientGroupForwarderPair
		if err := json.Unmarshal([]byte(encoded), &pair); err != nil ||
			!validDNSForwarderChoice(pair.Primary) || !validDNSForwarderChoice(pair.Secondary) {
			return nil, errors.New("database: stored client-group forwarder pair is invalid")
		}
		group.Primary, group.Secondary = pair.Primary, pair.Secondary
		result = append(result, group)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: iterate client-group forwarders: %w", err)
	}
	if result == nil {
		result = []DNSClientGroupForwarder{}
	}
	return result, nil
}

// ReplaceDNSClientGroupForwarders replaces forwarding overrides while
// retaining client groups that do not configure a forwarder pair.
func ReplaceDNSClientGroupForwarders(ctx context.Context, db *DB, groups []DNSClientGroupForwarder) error {
	if db == nil {
		return errors.New("database: client-group forwarding requires an open server database")
	}
	for _, group := range groups {
		if strings.TrimSpace(group.Name) == "" || strings.TrimSpace(group.MatchType) == "" || strings.TrimSpace(group.MatchValue) == "" ||
			!validDNSForwarderChoice(group.Primary) || !validDNSForwarderChoice(group.Secondary) {
			return errors.New("database: client-group forwarder is incomplete")
		}
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		return replaceDNSClientGroupForwardersTx(ctx, tx, groups)
	})
}

func replaceDNSClientGroupForwardersTx(ctx context.Context, tx *sql.Tx, groups []DNSClientGroupForwarder) error {
	if _, err := tx.ExecContext(ctx, `UPDATE client_groups SET forwarder_pair = '' WHERE forwarder_pair <> ''`); err != nil {
		return fmt.Errorf("database: clear prior client-group forwarders: %w", err)
	}
	for _, group := range groups {
		if group.MatchType == "credential" {
			var enabled int
			err := tx.QueryRowContext(ctx, `SELECT enabled FROM dns_client_credentials WHERE id = ?`, group.MatchValue).Scan(&enabled)
			if err != nil || enabled == 0 {
				return errors.New("database: client-group credential is missing or disabled")
			}
		}
		encoded, err := json.Marshal(dnsClientGroupForwarderPair{Primary: group.Primary, Secondary: group.Secondary})
		if err != nil {
			return fmt.Errorf("database: encode client-group forwarder pair: %w", err)
		}
		var id int64
		err = tx.QueryRowContext(ctx, `SELECT id FROM client_groups WHERE name = ?`, group.Name).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO client_groups (name, match_type, match_value, forwarder_pair, enabled)
				VALUES (?, ?, ?, ?, ?)`, group.Name, group.MatchType, group.MatchValue, string(encoded), boolInt(group.Enabled)); err != nil {
				return fmt.Errorf("database: save client-group forwarder: %w", err)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("database: find client group for forwarder: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE client_groups SET match_type = ?, match_value = ?, forwarder_pair = ?, enabled = ? WHERE id = ?`,
			group.MatchType, group.MatchValue, string(encoded), boolInt(group.Enabled), id); err != nil {
			return fmt.Errorf("database: update client-group forwarder: %w", err)
		}
	}
	return nil
}

// ReplaceDNSForwardingConfiguration atomically replaces both types of
// forwarding policy used by the no-JavaScript settings form.
func ReplaceDNSForwardingConfiguration(ctx context.Context, db *DB, rules []DNSConditionalForwarder, groups []DNSClientGroupForwarder) error {
	if db == nil {
		return errors.New("database: DNS forwarding requires an open server database")
	}
	for _, rule := range rules {
		if strings.TrimSpace(rule.MatchType) == "" || strings.TrimSpace(rule.MatchValue) == "" ||
			!validDNSForwarderChoice(rule.Primary) || !validDNSForwarderChoice(rule.Secondary) {
			return errors.New("database: conditional DNS forwarder is incomplete")
		}
	}
	for _, group := range groups {
		if strings.TrimSpace(group.Name) == "" || strings.TrimSpace(group.MatchType) == "" || strings.TrimSpace(group.MatchValue) == "" ||
			!validDNSForwarderChoice(group.Primary) || !validDNSForwarderChoice(group.Secondary) {
			return errors.New("database: client-group forwarder is incomplete")
		}
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if err := replaceDNSConditionalForwardersTx(ctx, tx, rules); err != nil {
			return err
		}
		return replaceDNSClientGroupForwardersTx(ctx, tx, groups)
	})
}
