package database

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

func TestReencryptEncryptedValuesProcessesServerAndUsersBatches(t *testing.T) {
	ctx := context.Background()
	serverDB, err := OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverDB.Close() })
	if err := EnsureServerSchema(ctx, serverDB); err != nil {
		t.Fatal(err)
	}
	usersDB, err := OpenUsers(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = usersDB.Close() })
	if err := EnsureUsersSchema(ctx, usersDB); err != nil {
		t.Fatal(err)
	}

	oldKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	oldCipher, err := security.NewCipher(oldKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	newCipher, err := security.NewCipher(newKey, 2)
	if err != nil {
		t.Fatal(err)
	}
	ring := security.NewKeyRing(newCipher, oldCipher)
	reencrypt := func(value string) (string, bool, error) {
		_, replacement, changed, err := ring.DecryptAndReencrypt(value)
		return replacement, changed, err
	}
	seal := func(value string) string {
		t.Helper()
		encoded, err := oldCipher.EncryptString(value)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}

	for i := range 205 {
		name := fmt.Sprintf("rotation-channel-%03d", i)
		if _, err := serverDB.Exec(`INSERT INTO notification_channels (name, type, credentials) VALUES (?, 'test', ?)`, name, seal(name+"-credential")); err != nil {
			t.Fatalf("insert notification channel %d: %v", i, err)
		}
	}
	aesBody := seal("AES report body")
	contact := seal("researcher@example.test")
	if _, err := serverDB.Exec(`INSERT INTO security_reports (tracking_id, id_window, severity, component, body_enc, body_alg, contact_enc, token_hash) VALUES (?, 1, 'low', 'test', ?, 'aes-256-gcm', ?, 'hash-aes')`, "sec_aes_rotation", []byte(aesBody), []byte(contact)); err != nil {
		t.Fatalf("insert AES security report: %v", err)
	}
	pgpBody := []byte("pgp:opaque-ciphertext")
	if _, err := serverDB.Exec(`INSERT INTO security_reports (tracking_id, id_window, severity, component, body_enc, body_alg, token_hash) VALUES (?, 2, 'low', 'test', ?, 'pgp', 'hash-pgp')`, "sec_pgp_rotation", pgpBody); err != nil {
		t.Fatalf("insert PGP security report: %v", err)
	}
	if _, err := usersDB.Exec(`INSERT INTO totp_secrets (user_type, user_id, secret, state) VALUES ('user', 44, ?, 'active')`, EncodeTOTPSecret(seal("totp-seed"))); err != nil {
		t.Fatalf("insert TOTP secret: %v", err)
	}
	if _, err := usersDB.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES (1, 'rotation-owner', 'rotation-owner@example.test', 'hash')`); err != nil {
		t.Fatalf("insert organization owner: %v", err)
	}
	if _, err := usersDB.Exec(`INSERT INTO organizations (id, slug, name, owner_id) VALUES (1, 'rotation-org', 'Rotation Org', 1)`); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if _, err := usersDB.Exec(`INSERT INTO zones (id, org_id, name, verification_token_encrypted) VALUES (1, 1, 'rotation.example.test', ?)`, seal("zone-verification")); err != nil {
		t.Fatalf("insert encrypted zone verification token: %v", err)
	}
	if _, err := usersDB.Exec(`INSERT INTO dnssec_keys (id, zone_id, algorithm, public_key, private_key_encrypted) VALUES (1, 1, 13, 'public', ?)`, seal("dnssec-private-key")); err != nil {
		t.Fatalf("insert encrypted DNSSEC private key: %v", err)
	}
	if _, err := usersDB.Exec(`INSERT INTO tsig_keys (id, org_id, name, secret_encrypted) VALUES (1, 1, 'rotation-tsig', ?)`, seal("tsig-secret")); err != nil {
		t.Fatalf("insert encrypted TSIG secret: %v", err)
	}
	if _, err := usersDB.Exec(`INSERT INTO git_sync_settings (id, org_id, remote_url, credential_encrypted) VALUES (1, 1, 'https://git.example.test/zone', ?)`, seal("git-credential")); err != nil {
		t.Fatalf("insert encrypted Git sync credential: %v", err)
	}
	if _, err := usersDB.Exec(`INSERT INTO org_git_sync_settings (org_id, remote_url, credential_encrypted) VALUES (1, 'https://git.example.test/org', ?)`, seal("org-git-credential")); err != nil {
		t.Fatalf("insert encrypted organization Git sync credential: %v", err)
	}

	serverResult, err := ReencryptEncryptedValues(ctx, serverDB, newCipher.Version(), reencrypt)
	if err != nil {
		t.Fatalf("reencrypt server database: %v", err)
	}
	if serverResult.RowsReencrypted != 207 {
		t.Fatalf("server rows re-encrypted = %d, want 207", serverResult.RowsReencrypted)
	}
	usersResult, err := ReencryptEncryptedValues(ctx, usersDB, newCipher.Version(), reencrypt)
	if err != nil {
		t.Fatalf("reencrypt users database: %v", err)
	}
	if usersResult.RowsReencrypted != 6 {
		t.Fatalf("users rows re-encrypted = %d, want 6", usersResult.RowsReencrypted)
	}

	var encodedBody, encodedContact []byte
	if err := serverDB.QueryRow(`SELECT body_enc, contact_enc FROM security_reports WHERE tracking_id = ?`, "sec_aes_rotation").Scan(&encodedBody, &encodedContact); err != nil {
		t.Fatal(err)
	}
	if body, err := newCipher.DecryptString(string(encodedBody)); err != nil || body != "AES report body" {
		t.Fatalf("rotated report body = %q, %v", body, err)
	}
	if value, err := newCipher.DecryptString(string(encodedContact)); err != nil || value != "researcher@example.test" {
		t.Fatalf("rotated researcher contact = %q, %v", value, err)
	}
	var gotPGP []byte
	if err := serverDB.QueryRow(`SELECT body_enc FROM security_reports WHERE tracking_id = ?`, "sec_pgp_rotation").Scan(&gotPGP); err != nil {
		t.Fatal(err)
	}
	if string(gotPGP) != string(pgpBody) {
		t.Fatalf("PGP report body changed during AES key rotation: %q", gotPGP)
	}
	var wrappedTOTP string
	if err := usersDB.QueryRow(`SELECT secret FROM totp_secrets WHERE user_type = 'user' AND user_id = 44`).Scan(&wrappedTOTP); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(wrappedTOTP, "enc:v2:") {
		t.Fatalf("rotated TOTP value prefix = %q, want enc:v2:", wrappedTOTP[:min(len(wrappedTOTP), 12)])
	}
	if seed, err := newCipher.DecryptString(DecodeTOTPSecret(wrappedTOTP)); err != nil || seed != "totp-seed" {
		t.Fatalf("rotated TOTP seed = %q, %v", seed, err)
	}
	for _, check := range []struct {
		table  string
		column string
		id     int
		plain  string
	}{
		{table: "dnssec_keys", column: "private_key_encrypted", id: 1, plain: "dnssec-private-key"},
		{table: "tsig_keys", column: "secret_encrypted", id: 1, plain: "tsig-secret"},
		{table: "git_sync_settings", column: "credential_encrypted", id: 1, plain: "git-credential"},
		{table: "org_git_sync_settings", column: "credential_encrypted", id: 1, plain: "org-git-credential"},
	} {
		var encrypted string
		var version int
		query := "SELECT " + check.column + ", key_version FROM " + check.table + " WHERE id = ?"
		if check.table == "org_git_sync_settings" {
			query = "SELECT " + check.column + ", key_version FROM " + check.table + " WHERE org_id = ?"
		}
		if err := usersDB.QueryRow(query, check.id).Scan(&encrypted, &version); err != nil {
			t.Fatalf("read rotated %s: %v", check.table, err)
		}
		if got, err := newCipher.DecryptString(encrypted); err != nil || got != check.plain {
			t.Fatalf("rotated %s value = %q, %v", check.table, got, err)
		}
		if version != newCipher.Version() {
			t.Fatalf("rotated %s key version = %d, want %d", check.table, version, newCipher.Version())
		}
	}
}

func TestReencryptEncryptedValuesFailsClosedOnUnreadableRow(t *testing.T) {
	ctx := context.Background()
	db, err := OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO notification_channels (name, type, credentials) VALUES ('bad-cipher', 'test', 'not-ciphertext')`); err != nil {
		t.Fatal(err)
	}
	_, err = ReencryptEncryptedValues(ctx, db, 2, func(string) (string, bool, error) {
		return "", false, security.ErrDecryptFailed
	})
	if err == nil || !strings.Contains(err.Error(), "notification_channels") || strings.Contains(err.Error(), "not-ciphertext") {
		t.Fatalf("rotation error = %v, want a fail-closed table-level error without ciphertext", err)
	}
}

func TestReencryptEncryptedValuesResumesAfterBatchFailure(t *testing.T) {
	ctx := context.Background()
	db, err := OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	oldKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	oldCipher, err := security.NewCipher(oldKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	newCipher, err := security.NewCipher(newKey, 2)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 150 {
		sealed, err := oldCipher.EncryptString(fmt.Sprintf("credential-%03d", i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO notification_channels (name, type, credentials) VALUES (?, 'test', ?)`, fmt.Sprintf("resume-channel-%03d", i), sealed); err != nil {
			t.Fatalf("insert notification channel %d: %v", i, err)
		}
	}
	ring := security.NewKeyRing(newCipher, oldCipher)
	interruptAfter := 120
	calls := 0
	interrupted := func(value string) (string, bool, error) {
		calls++
		if calls == interruptAfter {
			return "", false, errors.New("injected rotation interruption")
		}
		_, replacement, changed, err := ring.DecryptAndReencrypt(value)
		return replacement, changed, err
	}
	result, err := ReencryptEncryptedValues(ctx, db, newCipher.Version(), interrupted)
	if err == nil || result.RowsReencrypted != encryptionRotationBatchSize {
		t.Fatalf("interrupted rotation = (%d rows, %v), want one committed batch and an error", result.RowsReencrypted, err)
	}
	resumed, err := ReencryptEncryptedValues(ctx, db, newCipher.Version(), func(value string) (string, bool, error) {
		_, replacement, changed, err := ring.DecryptAndReencrypt(value)
		return replacement, changed, err
	})
	if err != nil {
		t.Fatalf("resume interrupted rotation: %v", err)
	}
	if resumed.RowsReencrypted != 50 {
		t.Fatalf("resumed rows re-encrypted = %d, want 50 remaining rows", resumed.RowsReencrypted)
	}
	repeated, err := ReencryptEncryptedValues(ctx, db, newCipher.Version(), func(value string) (string, bool, error) {
		_, replacement, changed, err := ring.DecryptAndReencrypt(value)
		return replacement, changed, err
	})
	if err != nil || repeated.RowsReencrypted != 0 {
		t.Fatalf("repeat completed rotation = (%d rows, %v), want zero rows and no error", repeated.RowsReencrypted, err)
	}
}
