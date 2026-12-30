package externalauth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

// Transaction is the short-lived server-side state for an external login.
type Transaction struct {
	Kind         string
	Provider     string
	Nonce        string
	CodeVerifier string
	RequestID    string
	APIStatus    string
	StateHash    string
}

// SaveTransaction stores only a digest of the browser state token.
func SaveTransaction(ctx context.Context, db *database.DB, kind, provider, state, nonce, verifier string, lifetime time.Duration) error {
	if db == nil || kind == "" || provider == "" || state == "" || (nonce == "" && kind != "saml_slo") || verifier == "" || lifetime <= 0 {
		return errors.New("external auth: invalid transaction")
	}
	now := time.Now().UTC()
	if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`DELETE FROM external_auth_transactions WHERE expires_at <= ?`, database.FormatTime(now)); err != nil {
		return err
	}
	_, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`INSERT INTO external_auth_transactions (state_hash, kind, provider, nonce, code_verifier, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`, security.HashToken(state), kind, provider, nonce, verifier,
		database.FormatTime(now), database.FormatTime(now.Add(lifetime)))
	return err
}

// ConsumeTransaction atomically consumes a still-valid state before a code exchange.
func ConsumeTransaction(ctx context.Context, db *database.DB, kind, provider, state string) (Transaction, error) {
	var transaction Transaction
	invalid := false
	if db == nil || kind == "" || provider == "" || state == "" {
		return transaction, errors.New("external auth: invalid transaction")
	}
	err := database.WithTransaction(ctx, db, func(tx *sql.Tx) error {
		expiresRaw := any(nil)
		stateUsed := 0
		hash := security.HashToken(state)
		if err := tx.QueryRowContext(ctx,
			`SELECT kind, provider, nonce, code_verifier, expires_at, api_status, state_used FROM external_auth_transactions WHERE state_hash = ?`, hash).
			Scan(&transaction.Kind, &transaction.Provider, &transaction.Nonce, &transaction.CodeVerifier, &expiresRaw, &transaction.APIStatus, &stateUsed); err != nil {
			return err
		}
		if transaction.Kind != kind || transaction.Provider != provider || !time.Now().UTC().Before(database.ScanTime(expiresRaw)) {
			if _, err := tx.ExecContext(ctx, `DELETE FROM external_auth_transactions WHERE state_hash = ?`, hash); err != nil {
				return err
			}
			invalid = true
			return nil
		}
		if strings.HasSuffix(transaction.Kind, "_api") {
			if stateUsed != 0 {
				if _, err := tx.ExecContext(ctx, `DELETE FROM external_auth_transactions WHERE state_hash = ?`, hash); err != nil {
					return err
				}
				invalid = true
				return nil
			}
			updated, err := tx.ExecContext(ctx, `UPDATE external_auth_transactions SET state_used = 1 WHERE state_hash = ? AND state_used = 0`, hash)
			if err != nil {
				return err
			}
			count, err := updated.RowsAffected()
			if err != nil {
				return err
			}
			if count != 1 {
				invalid = true
				return nil
			}
			transaction.StateHash = hash
			return nil
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM external_auth_transactions WHERE state_hash = ?`, hash)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return errors.New("external auth: invalid transaction")
		}
		return nil
	})
	if err == nil && invalid {
		return Transaction{}, errors.New("external auth: invalid transaction")
	}
	return transaction, err
}

// TransactionKind returns the kind of an unexpired state token for one provider.
func TransactionKind(ctx context.Context, db *database.DB, provider, state string) (string, error) {
	if db == nil || provider == "" || state == "" {
		return "", errors.New("external auth: invalid transaction")
	}
	var kind string
	var expires any
	err := database.QueryRowContext(ctx, db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&kind, &expires)
	}, `SELECT kind, expires_at FROM external_auth_transactions WHERE state_hash = ? AND provider = ?`, security.HashToken(state), provider)
	if err != nil || !time.Now().UTC().Before(database.ScanTime(expires)) {
		return "", errors.New("external auth: invalid transaction")
	}
	return kind, nil
}

// BindAPIOnboarding atomically binds an onboarding request ID to its pre-auth cookie.
func BindAPIOnboarding(ctx context.Context, db *database.DB, kind, provider, requestID string) (string, string, error) {
	var stateHash, preauth string
	if db == nil || kind == "" || provider == "" || requestID == "" {
		return "", "", errors.New("external auth: invalid API onboarding")
	}
	err := database.WithTransaction(ctx, db, func(tx *sql.Tx) error {
		var expires any
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT state_hash, nonce, expires_at, state_used FROM external_auth_transactions WHERE request_hash = ? AND kind = ? AND provider = ?`, security.HashToken(requestID), kind+"_api", provider).Scan(&stateHash, &preauth, &expires, &used); err != nil {
			return err
		}
		if used != 0 || !time.Now().UTC().Before(database.ScanTime(expires)) || preauth == "" {
			return errors.New("external auth: invalid API onboarding")
		}
		updated, err := tx.ExecContext(ctx, `UPDATE external_auth_transactions SET state_used = 1 WHERE state_hash = ? AND state_used = 0`, stateHash)
		if err != nil {
			return err
		}
		count, err := updated.RowsAffected()
		if err != nil || count != 1 {
			return errors.New("external auth: invalid API onboarding")
		}
		return nil
	})
	if err != nil {
		return "", "", err
	}
	return stateHash, preauth, nil
}

// SaveAPITransaction creates an OIDC browser transaction bound to a native client secret.
func SaveAPITransaction(ctx context.Context, db *database.DB, provider, state, nonce, verifier, requestID string, lifetime time.Duration) error {
	return SaveProviderAPITransaction(ctx, db, "oidc", provider, state, nonce, verifier, requestID, lifetime)
}

// SaveProviderAPITransaction stores a browser transaction for a named external protocol.
func SaveProviderAPITransaction(ctx context.Context, db *database.DB, kind, provider, state, nonce, verifier, requestID string, lifetime time.Duration) error {
	if kind == "" || requestID == "" {
		return errors.New("external auth: invalid API transaction")
	}
	if err := SaveTransaction(ctx, db, kind+"_api", provider, state, nonce, verifier, lifetime); err != nil {
		return err
	}
	_, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`UPDATE external_auth_transactions SET request_hash = ?, api_status = 'pending' WHERE state_hash = ?`,
		security.HashToken(requestID), security.HashToken(state))
	return err
}

// CompleteAPITransaction makes a browser-authenticated result available for one native exchange.
func CompleteAPITransaction(ctx context.Context, db *database.DB, stateHash, code, result string) error {
	if db == nil || stateHash == "" || code == "" || result == "" {
		return errors.New("external auth: invalid API result")
	}
	res, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`UPDATE external_auth_transactions SET api_status = 'complete', api_result = ?, api_code_hash = ? WHERE state_hash = ? AND api_status = 'pending' AND expires_at > ?`,
		result, security.HashToken(code), stateHash, database.FormatTime(time.Now().UTC()))
	if err != nil {
		return err
	}
	count, err := res.RowsAffected()
	if err != nil || count != 1 {
		return errors.New("external auth: invalid API transaction")
	}
	return nil
}

// FailAPITransaction terminates a native login whose browser-side processing failed.
func FailAPITransaction(ctx context.Context, db *database.DB, stateHash string) error {
	return FailProviderAPITransaction(ctx, db, "oidc", stateHash)
}

// FailProviderAPITransaction removes a failed native login transaction.
func FailProviderAPITransaction(ctx context.Context, db *database.DB, kind, stateHash string) error {
	if db == nil || kind == "" || stateHash == "" {
		return errors.New("external auth: invalid API transaction")
	}
	_, err := database.ExecContext(ctx, db, database.TimeoutWrite, `DELETE FROM external_auth_transactions WHERE state_hash = ? AND kind = ?`, stateHash, kind+"_api")
	return err
}

// PollAPITransaction returns pending without consuming it, or atomically consumes a completed exchange.
func PollAPITransaction(ctx context.Context, db *database.DB, provider, requestID, code string) (string, bool, error) {
	return PollProviderAPITransaction(ctx, db, "oidc", provider, requestID, code)
}

// PollProviderAPITransaction polls and consumes a completed provider login.
func PollProviderAPITransaction(ctx context.Context, db *database.DB, kind, provider, requestID, code string) (string, bool, error) {
	var result string
	pending := false
	invalid := false
	if db == nil || kind == "" || provider == "" || requestID == "" {
		return "", false, errors.New("external auth: invalid API transaction")
	}
	err := database.WithTransaction(ctx, db, func(tx *sql.Tx) error {
		var status, codeHash string
		var expires any
		queryErr := tx.QueryRowContext(ctx, `SELECT api_status, api_result, api_code_hash, expires_at FROM external_auth_transactions WHERE request_hash = ? AND kind = ? AND provider = ?`, security.HashToken(requestID), kind+"_api", provider).Scan(&status, &result, &codeHash, &expires)
		if queryErr != nil || !time.Now().UTC().Before(database.ScanTime(expires)) {
			if _, err := tx.ExecContext(ctx, `DELETE FROM external_auth_transactions WHERE request_hash = ?`, security.HashToken(requestID)); err != nil {
				return err
			}
			invalid = true
			return nil
		}
		if status == "pending" {
			if code != "" {
				if _, err := tx.ExecContext(ctx, `DELETE FROM external_auth_transactions WHERE request_hash = ?`, security.HashToken(requestID)); err != nil {
					return err
				}
				invalid = true
				return nil
			}
			pending = true
			return nil
		}
		if status != "complete" || (code != "" && codeHash != security.HashToken(code)) {
			if _, err := tx.ExecContext(ctx, `DELETE FROM external_auth_transactions WHERE request_hash = ?`, security.HashToken(requestID)); err != nil {
				return err
			}
			invalid = true
			return nil
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM external_auth_transactions WHERE request_hash = ? AND api_status = 'complete'`, security.HashToken(requestID))
		if err != nil {
			return err
		}
		count, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			invalid = true
			return nil
		}
		return nil
	})
	if err == nil && invalid {
		return "", false, errors.New("external auth: invalid API transaction")
	}
	return result, pending, err
}

// SavePending persists a short-lived onboarding payload under a digest of its cookie.
func SavePending(ctx context.Context, db *database.DB, cookie string, payload []byte, lifetime time.Duration) error {
	if db == nil || cookie == "" || len(payload) == 0 || lifetime <= 0 {
		return errors.New("external auth: invalid pending login")
	}
	now := time.Now().UTC()
	if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`DELETE FROM external_auth_pending WHERE expires_at <= ?`, database.FormatTime(now)); err != nil {
		return err
	}
	_, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`INSERT INTO external_auth_pending (preauth_hash, payload, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		security.HashToken(cookie), string(payload), database.FormatTime(now), database.FormatTime(now.Add(lifetime)))
	return err
}

// LoadPending reads an unexpired onboarding payload without consuming it.
func LoadPending(ctx context.Context, db *database.DB, cookie string) ([]byte, error) {
	if db == nil || cookie == "" {
		return nil, errors.New("external auth: invalid pending login")
	}
	var payload string
	var expires any
	err := database.QueryRowContext(ctx, db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&payload, &expires)
	}, `SELECT payload, expires_at FROM external_auth_pending WHERE preauth_hash = ?`, security.HashToken(cookie))
	if err != nil || !time.Now().UTC().Before(database.ScanTime(expires)) {
		return nil, errors.New("external auth: invalid pending login")
	}
	return []byte(payload), nil
}

// ConsumePending atomically removes an unexpired onboarding transaction.
func ConsumePending(ctx context.Context, db *database.DB, cookie string) ([]byte, error) {
	if db == nil || cookie == "" {
		return nil, errors.New("external auth: invalid pending login")
	}
	hash := security.HashToken(cookie)
	var payload string
	err := database.WithTransaction(ctx, db, func(tx *sql.Tx) error {
		var expires any
		if err := tx.QueryRowContext(ctx,
			`SELECT payload, expires_at FROM external_auth_pending WHERE preauth_hash = ?`, hash).Scan(&payload, &expires); err != nil {
			return err
		}
		if !time.Now().UTC().Before(database.ScanTime(expires)) {
			return errors.New("external auth: invalid pending login")
		}
		result, err := tx.ExecContext(ctx,
			`DELETE FROM external_auth_pending WHERE preauth_hash = ? AND expires_at > ?`, hash, database.FormatTime(time.Now().UTC()))
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return errors.New("external auth: invalid pending login")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return []byte(payload), nil
}

// RemoveProviderTransactions expires transient browser and onboarding state for a provider.
func RemoveProviderTransactions(ctx context.Context, db *database.DB, kind, provider string) error {
	if db == nil || kind == "" || provider == "" || strings.Contains(provider, "/") {
		return errors.New("external auth: invalid provider")
	}
	if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`DELETE FROM external_auth_transactions WHERE kind = ? AND provider = ?`, kind, provider); err != nil {
		return err
	}
	_, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`DELETE FROM external_auth_pending WHERE payload LIKE ?`, "%\"provider\":\""+provider+"\"%")
	return err
}

// RecordSAMLAssertion reserves a signed assertion ID until its validity window ends.
func RecordSAMLAssertion(ctx context.Context, db *database.DB, provider, assertionID string, expiresAt time.Time) error {
	if db == nil || provider == "" || assertionID == "" || len(assertionID) > 512 || !expiresAt.After(time.Now().UTC()) {
		return errors.New("external auth: invalid SAML assertion replay record")
	}
	now := time.Now().UTC()
	if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`DELETE FROM external_auth_assertion_replays WHERE expires_at <= ?`, database.FormatTime(now)); err != nil {
		return err
	}
	_, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`INSERT INTO external_auth_assertion_replays (assertion_hash, provider, expires_at) VALUES (?, ?, ?)`,
		security.HashToken(provider+"\x00"+assertionID), provider, database.FormatTime(expiresAt.UTC()))
	return err
}
