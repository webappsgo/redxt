package database

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const clusterJoinTokenLifetime = 15 * time.Minute

var (
	ErrClusterJoinTokenInvalid = errors.New("database: invalid or expired cluster join token")
	ErrClusterJoinVersion      = errors.New("database: cluster join version mismatch")
)

// ClusterJoinToken contains the one-time plaintext token only at creation.
type ClusterJoinToken struct {
	ID        string
	Token     string
	Hostname  string
	Label     string
	ExpiresAt time.Time
}

// CreateClusterJoinToken stores only the SHA-256 digest and invalidates any
// earlier unused token bound to the same hostname.
func CreateClusterJoinToken(ctx context.Context, db *DB, hostname, label, createdBy, createdOn string) (ClusterJoinToken, error) {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	label = strings.TrimSpace(label)
	if db == nil || hostname == "" || len(label) > 320 {
		return ClusterJoinToken{}, errors.New("database: invalid cluster join token details")
	}
	token, err := randomJoinToken()
	if err != nil {
		return ClusterJoinToken{}, err
	}
	id, err := randomJoinID()
	if err != nil {
		return ClusterJoinToken{}, err
	}
	now := time.Now().UTC()
	expires := now.Add(clusterJoinTokenLifetime)
	digest := sha256.Sum256([]byte(token))
	err = WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO srv_cluster_state (key, node_id, value, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT (key, node_id) DO UPDATE SET updated_at = excluded.updated_at`, "cluster.join_token_generation", hostname, "serialized", FormatTime(now)); err != nil {
			return fmt.Errorf("database: serialize cluster join token creation: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE cluster_join_tokens SET expires_at = ? WHERE hostname = ? AND used_at IS NULL`, FormatTime(now), hostname); err != nil {
			return fmt.Errorf("database: expire prior cluster join token: %w", err)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO cluster_join_tokens (id, token_hash, hostname, label, created_by, created_on, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, id, hex.EncodeToString(digest[:]), hostname, label, createdBy, createdOn, FormatTime(now), FormatTime(expires))
		if err != nil {
			return fmt.Errorf("database: create cluster join token: %w", err)
		}
		return nil
	})
	if err != nil {
		return ClusterJoinToken{}, err
	}
	return ClusterJoinToken{ID: id, Token: token, Hostname: hostname, Label: label, ExpiresAt: expires}, nil
}

// ConsumeClusterJoinToken atomically consumes a hostname-bound token after the
// caller has checked the binary version. Version mismatches leave it unused.
func ConsumeClusterJoinToken(ctx context.Context, db *DB, token, hostname string, versionMatches bool) (string, error) {
	if !versionMatches {
		return "", ErrClusterJoinVersion
	}
	if db == nil || token == "" || hostname == "" {
		return "", ErrClusterJoinTokenInvalid
	}
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	now := time.Now().UTC()
	id := ""
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		var candidate string
		err := tx.QueryRowContext(ctx, `SELECT id FROM cluster_join_tokens WHERE token_hash = ? AND lower(hostname) = ? AND used_at IS NULL AND expires_at > ?`, hash, hostname, FormatTime(now)).Scan(&candidate)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrClusterJoinTokenInvalid
		}
		if err != nil {
			return fmt.Errorf("database: read cluster join token: %w", err)
		}
		result, err := tx.ExecContext(ctx, `UPDATE cluster_join_tokens SET used_at = ?, lockout_until = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?`, FormatTime(now), FormatTime(now.AddDate(0, 0, 90)), candidate, FormatTime(now))
		if err != nil {
			return fmt.Errorf("database: consume cluster join token: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("database: verify cluster join token consumption: %w", err)
		}
		if count != 1 {
			return ErrClusterJoinTokenInvalid
		}
		id = candidate
		return nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// ValidateClusterJoinToken checks a token without consuming it. The caller
// uses this before preparing the bootstrap response so preparation failures do
// not burn an enrollment token.
func ValidateClusterJoinToken(ctx context.Context, db *DB, token, hostname string) (string, error) {
	if db == nil || token == "" || hostname == "" {
		return "", ErrClusterJoinTokenInvalid
	}
	digest := sha256.Sum256([]byte(token))
	var id string
	err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&id)
	}, `SELECT id FROM cluster_join_tokens WHERE token_hash = ? AND lower(hostname) = ? AND used_at IS NULL AND expires_at > ?`,
		hex.EncodeToString(digest[:]), strings.ToLower(strings.TrimSpace(hostname)), FormatTime(time.Now().UTC()))
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrClusterJoinTokenInvalid
	}
	if err != nil {
		return "", fmt.Errorf("database: validate cluster join token: %w", err)
	}
	return id, nil
}

// ClusterJoinHostnameExists reports whether the shared node registry already
// contains the requested hostname.
func ClusterJoinHostnameExists(ctx context.Context, db *DB, hostname string) (bool, error) {
	var exists bool
	err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&exists)
	}, `SELECT EXISTS (SELECT 1 FROM cluster_nodes WHERE lower(hostname) = ?)`, strings.ToLower(strings.TrimSpace(hostname)))
	if err != nil {
		return false, fmt.Errorf("database: check cluster join hostname: %w", err)
	}
	return exists, nil
}

// RegisterClusterJoinNode creates the joining node's heartbeat row and records
// token ownership in one transaction.
func RegisterClusterJoinNode(ctx context.Context, db *DB, tokenID string, node Node) error {
	if db == nil || tokenID == "" || node.ID == "" {
		return errors.New("database: invalid cluster join token registration")
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE cluster_join_tokens SET used_by = ? WHERE id = ? AND used_at IS NOT NULL AND used_by IS NULL`, node.ID, tokenID)
		if err != nil {
			return fmt.Errorf("database: register cluster join token owner: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("database: verify cluster join token owner: %w", err)
		}
		if count != 1 {
			return ErrClusterJoinTokenInvalid
		}
		joinedAt := node.JoinedAt
		if joinedAt.IsZero() {
			joinedAt = time.Now().UTC()
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO cluster_nodes (node_id, display_name, hostname, address, public_url, app_version, commit_hash, installation_secret_version, server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version, learned_origins_version, state, last_seen, joined_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, node.ID, node.DisplayName, node.Hostname, node.Address, node.PublicURL, node.AppVersion, node.CommitHash, node.InstallationSecretVersion, node.EncryptionKeyVersion, node.CookieSigningKeyVersion, node.CSRFTokenSecretVersion, node.LearnedOriginsVersion, NodeHealthy, FormatTime(joinedAt), FormatTime(joinedAt))
		if err != nil {
			return fmt.Errorf("database: register joined cluster node: %w", err)
		}
		return nil
	})
}

// RegisterAutomatedClusterNode inserts a node enrolled with the cluster API
// key. Unlike a one-time token join, this enrollment has no token row to bind.
func RegisterAutomatedClusterNode(ctx context.Context, db *DB, node Node) error {
	if db == nil || node.ID == "" || node.Hostname == "" || node.PublicURL == "" {
		return errors.New("database: invalid automated cluster node registration")
	}
	joinedAt := node.JoinedAt
	if joinedAt.IsZero() {
		joinedAt = time.Now().UTC()
	}
	_, err := ExecContext(ctx, db, TimeoutWrite,
		`INSERT INTO cluster_nodes (node_id, display_name, hostname, address, public_url, app_version, commit_hash, installation_secret_version, server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version, learned_origins_version, state, last_seen, joined_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		node.ID, node.DisplayName, node.Hostname, node.Address, node.PublicURL, node.AppVersion, node.CommitHash,
		node.InstallationSecretVersion, node.EncryptionKeyVersion, node.CookieSigningKeyVersion,
		node.CSRFTokenSecretVersion, node.LearnedOriginsVersion, NodeHealthy, FormatTime(joinedAt), FormatTime(joinedAt))
	if err != nil {
		return fmt.Errorf("database: register automated cluster node: %w", err)
	}
	return nil
}

func randomJoinToken() (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	limit := big.NewInt(int64(len(alphabet)))
	var token strings.Builder
	token.Grow(37)
	token.WriteString("node_")
	for range 32 {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", fmt.Errorf("database: generate cluster join token: %w", err)
		}
		token.WriteByte(alphabet[n.Int64()])
	}
	return token.String(), nil
}

func randomJoinID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("database: generate cluster join token ID: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
