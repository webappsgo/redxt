package startup

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/scheduler"
)

func noopHandler(context.Context) error { return nil }

// Built-in task registration must use PART 19's global/local classification
// so global tasks acquire a cluster lock and local tasks run on every node.
func TestConfiguredTaskUsesGlobalTaskClassification(t *testing.T) {
	defaults := config.DefaultConfig().Server.Scheduler.Tasks
	globalTasks := []string{
		"ssl_renewal", "geoip_update", "blocklist_update",
		"cve_update", "backup_daily", "update_check", "privacy_request_worker",
		"cluster_prune",
	}
	for _, name := range globalTasks {
		task := configuredTask(name, defaults[name], noopHandler)
		if !task.ClusterAware {
			t.Errorf("configuredTask(%q).ClusterAware = false, want true", name)
		}
		if err := scheduler.New(nil, "node-a", time.UTC, time.Hour, nil, nil).Register(task); err != nil {
			t.Errorf("Register(%q): %v", name, err)
		}
	}

	localTasks := []string{
		"session_cleanup", "token_cleanup", "privacy_request_cleanup", "log_rotation",
		"healthcheck_self", "health_probe", "tor_health", "cluster_heartbeat",
	}
	for _, name := range localTasks {
		task := configuredTask(name, defaults[name], noopHandler)
		if task.ClusterAware {
			t.Errorf("configuredTask(%q).ClusterAware = true, want false", name)
		}
		if err := scheduler.New(nil, "node-a", time.UTC, time.Hour, nil, nil).Register(task); err != nil {
			t.Errorf("Register(%q): %v", name, err)
		}
	}
}

// The daily 03:00 cron expression must resolve to 03:00 in the configured
// timezone, which is the concrete guarantee PART 15's renewal check relies on.
func TestSSLRenewalScheduleFiresAtThree(t *testing.T) {
	tasks := config.DefaultConfig().Server.Scheduler.Tasks
	parsed, err := scheduler.ParseSchedule(tasks["ssl_renewal"].Schedule)
	if err != nil {
		t.Fatalf("ParseSchedule: %v", err)
	}

	next, err := parsed.Next(time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC), time.UTC)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	want := time.Date(2026, 8, 26, 3, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next ssl_renewal run = %s, want %s", next, want)
	}
}

func TestConfiguredTaskRejectsInvalidSchedule(t *testing.T) {
	task := configuredTask("ssl_renewal", config.SchedulerTask{
		Schedule: "not a cron expression",
		Enabled:  true,
	}, noopHandler)
	if err := scheduler.New(nil, "node-a", time.UTC, time.Hour, nil, nil).Register(task); err == nil {
		t.Fatal("expected an invalid schedule to be rejected")
	}
}

func TestTokenCleanupRemovesUsedAndExpiredAuthChallenges(t *testing.T) {
	db, err := database.Open(config.Database{Type: database.DriverSQLite}, t.TempDir(), database.UsersDBFile, "users")
	if err != nil {
		t.Fatalf("Open users DB: %v", err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := database.EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	now := time.Now().UTC()
	unix := now.Unix()
	for id := int64(1); id <= 4; id++ {
		if _, err := db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES (?, ?, ?, 'hash')`, id, fmt.Sprintf("user-%d", id), fmt.Sprintf("user-%d@example.test", id)); err != nil {
			t.Fatalf("insert user %d: %v", id, err)
		}
	}
	for _, row := range []struct {
		userID int64
		expiry time.Time
	}{
		{userID: 1, expiry: now.Add(-time.Minute)},
		{userID: 2, expiry: now.Add(time.Minute)},
	} {
		if _, err := db.Exec(`INSERT INTO totp_secrets (user_id, secret_encrypted, confirmed, pending_expires_at) VALUES (?, 'encrypted', 0, ?)`, row.userID, database.FormatTime(row.expiry)); err != nil {
			t.Fatalf("insert pending TOTP for user %d: %v", row.userID, err)
		}
		if _, err := db.Exec(`INSERT INTO passkeys (user_id, credential_id, public_key, confirmed, pending_expires_at) VALUES (?, ?, 'public-key', 0, ?)`, row.userID+2, fmt.Sprintf("credential-%d", row.userID), database.FormatTime(row.expiry)); err != nil {
			t.Fatalf("insert pending passkey for user %d: %v", row.userID+2, err)
		}
	}
	for _, row := range []struct {
		id     string
		expiry int64
		used   any
	}{
		{id: "challenge-expired", expiry: unix - 1},
		{id: "challenge-used", expiry: unix + 600, used: unix - 1},
		{id: "challenge-live", expiry: unix + 600},
	} {
		if _, err := db.Exec(`INSERT INTO webauthn_challenges
			(id, purpose, challenge, rp_id, origin, session_data, expires_at, used_at)
			VALUES (?, 'login', 'c', 'example.test', 'https://example.test', '{}', ?, ?)`, row.id, row.expiry, row.used); err != nil {
			t.Fatalf("insert challenge %q: %v", row.id, err)
		}
		if _, err := db.Exec(`INSERT INTO reauth_proofs (id, user_id, binding, expires_at, used_at)
			VALUES (?, 1, 'binding', ?, ?)`, row.id, row.expiry, row.used); err != nil {
			t.Fatalf("insert proof %q: %v", row.id, err)
		}
		if _, err := db.Exec(`INSERT INTO recovery_acknowledgements
			(id_hash, user_type, user_id, credential_kind, credential_id, set_id, expires_at, used_at)
			VALUES (?, 'user', 1, 'totp', 'credential', 'set', ?, ?)`, row.id, row.expiry, row.used); err != nil {
			t.Fatalf("insert recovery acknowledgement %q: %v", row.id, err)
		}
	}
	for _, row := range []struct {
		setID   string
		state   string
		created int64
	}{
		{setID: "pending-expired", state: "pending_ack", created: unix - 901},
		{setID: "pending-live", state: "pending_ack", created: unix - 14*60},
		{setID: "active-old", state: "active", created: unix - 3600},
	} {
		if _, err := db.Exec(`INSERT INTO recovery_keys
			(user_type, user_id, set_id, key_hash, state, created_at)
			VALUES ('user', 1, ?, ?, ?, ?)`, row.setID, "hash-"+row.setID, row.state, row.created); err != nil {
			t.Fatalf("insert recovery key set %q: %v", row.setID, err)
		}
	}
	server := &Server{UsersDB: db, ServerDB: db}
	if err := server.cleanupExpiredTokens(ctx); err != nil {
		t.Fatalf("cleanupExpiredTokens: %v", err)
	}
	for _, table := range []string{"webauthn_challenges", "reauth_proofs", "recovery_acknowledgements"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("%s rows = %d, want only the live row", table, count)
		}
	}
	var recoverySets int
	if err := db.QueryRow(`SELECT COUNT(*) FROM recovery_keys`).Scan(&recoverySets); err != nil {
		t.Fatalf("count recovery keys: %v", err)
	}
	if recoverySets != 2 {
		t.Errorf("recovery key rows = %d, want live pending and active rows only", recoverySets)
	}
	var expiredSet int
	if err := db.QueryRow(`SELECT COUNT(*) FROM recovery_keys WHERE set_id = 'pending-expired'`).Scan(&expiredSet); err != nil {
		t.Fatalf("count expired recovery key set: %v", err)
	}
	if expiredSet != 0 {
		t.Errorf("expired pending recovery key rows = %d, want 0", expiredSet)
	}
	for _, check := range []struct {
		table string
		id    int64
	}{{table: "totp_secrets", id: 1}, {table: "passkeys", id: 3}} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM `+check.table+` WHERE user_id = ?`, check.id).Scan(&count); err != nil {
			t.Fatalf("count pending %s: %v", check.table, err)
		}
		if count != 0 {
			t.Errorf("expired pending %s rows = %d, want 0", check.table, count)
		}
	}
	var pendingTOTP, pendingPasskey int
	if err := db.QueryRow(`SELECT COUNT(*) FROM totp_secrets`).Scan(&pendingTOTP); err != nil {
		t.Fatalf("count live TOTP: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM passkeys`).Scan(&pendingPasskey); err != nil {
		t.Fatalf("count live passkeys: %v", err)
	}
	if pendingTOTP != 1 || pendingPasskey != 1 {
		t.Errorf("live pending credentials = TOTP:%d passkeys:%d, want one each", pendingTOTP, pendingPasskey)
	}
}
