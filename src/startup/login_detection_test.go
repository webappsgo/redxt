package startup

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/middleware"
)

type loginAlertNotifier struct {
	detections []string
}

func (n *loginAlertNotifier) NotifyBackupResult(context.Context, bool, string) {}
func (n *loginAlertNotifier) NotifySecurityAlert(_ context.Context, detection string, _ map[string]any) {
	n.detections = append(n.detections, detection)
}
func (n *loginAlertNotifier) NotifyServerLifecycle(context.Context, bool)              {}
func (n *loginAlertNotifier) NotifySchedulerFailure(context.Context, string)           {}
func (n *loginAlertNotifier) NotifyDatabaseFailure(context.Context, time.Time, string) {}
func (n *loginAlertNotifier) NotifyDiskLow(context.Context, string, int, uint64, int)  {}

func newLoginDetectionServer(t *testing.T) *Server {
	t.Helper()
	db, err := database.OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.EnsureServerSchema(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	allowlist, err := middleware.NewAllowlistLookup(nil)
	if err != nil {
		t.Fatal(err)
	}
	blocks, err := middleware.NewIPBlockLookup(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Config: config.DefaultConfig(), ServerDB: db, allowlistLookup: allowlist, ipBlockLookup: blocks}
}

func recordFailedLoginAttempts(t *testing.T, s *Server, ip string, count int) {
	t.Helper()
	for i := range count {
		finish, err := s.beginLoginAttempt(context.Background(), ip, "account-"+string(rune('a'+i%3)))
		if err != nil {
			t.Fatalf("begin login attempt %d: %v", i+1, err)
		}
		if err := finish(middleware.LoginAttemptFailed); err != nil {
			t.Fatalf("finish login attempt %d: %v", i+1, err)
		}
	}
}

func TestLoginDetectionBlocksAtBruteForceThresholdAndEscalates(t *testing.T) {
	s := newLoginDetectionServer(t)
	notifier := &loginAlertNotifier{}
	s.adminNotifier = notifier
	ctx := context.Background()
	ip := "203.0.113.61"
	cidr := ip + "/32"
	for _, want := range []struct {
		count       int
		duration    time.Duration
		offense     int
		blockType   string
		repeatAlert bool
	}{
		{count: 10, duration: time.Hour, offense: 1, blockType: "temporary"},
		{count: 10, duration: 4 * time.Hour, offense: 2, blockType: "extended"},
		{count: 10, duration: 24 * time.Hour, offense: 3, blockType: "extended"},
		{count: 10, duration: 7 * 24 * time.Hour, offense: 4, blockType: "extended", repeatAlert: true},
	} {
		if want.offense > 1 {
			past := database.FormatTime(time.Now().UTC().Add(-6 * time.Minute))
			if _, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
				`UPDATE ip_blocks SET expires_at = ? WHERE cidr = ?`, past, cidr); err != nil {
				t.Fatal(err)
			}
			if _, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
				`UPDATE failed_login_attempts SET failed_at = ? WHERE ip_address = ?`, past, ip); err != nil {
				t.Fatal(err)
			}
			if _, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
				`UPDATE login_detection_events SET detected_at = ? WHERE ip_address = ?`, past, ip); err != nil {
				t.Fatal(err)
			}
		}
		recordFailedLoginAttempts(t, s, ip, want.count)
		var blockType string
		var offense int
		var expires any
		if err := s.ServerDB.QueryRowContext(ctx,
			`SELECT block_type, offense_count, expires_at FROM ip_blocks WHERE cidr = ?`, cidr).Scan(&blockType, &offense, &expires); err != nil {
			t.Fatal(err)
		}
		if blockType != want.blockType || offense != want.offense {
			t.Fatalf("offense %d block = type %q count %d, want %q count %d", want.offense, blockType, offense, want.blockType, want.offense)
		}
		remaining := database.ScanTime(expires).Sub(time.Now().UTC())
		if remaining < want.duration-time.Minute || remaining > want.duration+time.Minute {
			t.Fatalf("offense %d remaining block duration = %s, want %s", want.offense, remaining, want.duration)
		}
		if !s.ipBlockLookup.Contains(ip) {
			t.Fatalf("offense %d did not update the live IP block matcher", want.offense)
		}
	}
	var repeatAlerts int
	if err := s.ServerDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM audit_log WHERE event = 'security.breach_detected' AND details LIKE '%repeat_ip_offender%'`).Scan(&repeatAlerts); err != nil {
		t.Fatal(err)
	}
	if repeatAlerts != 1 {
		t.Fatalf("repeat offender alerts = %d, want 1", repeatAlerts)
	}
	if len(notifier.detections) != 5 {
		t.Fatalf("admin security alerts = %#v", notifier.detections)
	}
	for i := range 4 {
		if notifier.detections[i] != "brute_force" {
			t.Fatalf("admin security alerts = %#v", notifier.detections)
		}
	}
	if notifier.detections[4] != "repeat_ip_offender" {
		t.Fatalf("admin security alerts = %#v", notifier.detections)
	}
}

func TestLoginDetectionHonorsDisabledEscalation(t *testing.T) {
	s := newLoginDetectionServer(t)
	s.Config.Server.Security.IPBlock.Escalation = false
	ip := "203.0.113.62"
	for offense := range 2 {
		if offense > 0 {
			past := database.FormatTime(time.Now().UTC().Add(-6 * time.Minute))
			if _, err := database.ExecContext(context.Background(), s.ServerDB, database.TimeoutWrite,
				`UPDATE ip_blocks SET expires_at = ? WHERE cidr = ?`, past, ip+"/32"); err != nil {
				t.Fatal(err)
			}
			if _, err := database.ExecContext(context.Background(), s.ServerDB, database.TimeoutWrite,
				`UPDATE failed_login_attempts SET failed_at = ? WHERE ip_address = ?`, past, ip); err != nil {
				t.Fatal(err)
			}
			if _, err := database.ExecContext(context.Background(), s.ServerDB, database.TimeoutWrite,
				`UPDATE login_detection_events SET detected_at = ? WHERE ip_address = ?`, past, ip); err != nil {
				t.Fatal(err)
			}
		}
		recordFailedLoginAttempts(t, s, ip, bruteForceAttemptThreshold)
	}
	var blockType string
	var expires any
	if err := s.ServerDB.QueryRowContext(context.Background(),
		`SELECT block_type, expires_at FROM ip_blocks WHERE cidr = ?`, ip+"/32").Scan(&blockType, &expires); err != nil {
		t.Fatal(err)
	}
	if blockType != "temporary" {
		t.Fatalf("block type = %q, want temporary while escalation is disabled", blockType)
	}
	remaining := database.ScanTime(expires).Sub(time.Now().UTC())
	if remaining < time.Hour-time.Minute || remaining > time.Hour+time.Minute {
		t.Fatalf("remaining block duration = %s, want one hour", remaining)
	}
}

func TestLoginDetectionCredentialStuffingAppliesTemporaryThrottle(t *testing.T) {
	s := newLoginDetectionServer(t)
	notifier := &loginAlertNotifier{}
	s.adminNotifier = notifier
	ip := "198.51.100.72"
	recordFailedLoginAttempts(t, s, ip, credentialStuffingThreshold)
	remaining, err := s.loginAttemptThrottle(context.Background(), ip)
	if err != nil {
		t.Fatal(err)
	}
	if remaining <= 0 || remaining > credentialStuffingWindow {
		t.Fatalf("credential stuffing throttle = %s, want a positive remainder no longer than %s", remaining, credentialStuffingWindow)
	}
	var detected int
	if err := s.ServerDB.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM audit_log WHERE event = 'security.breach_detected' AND details LIKE '%credential_stuffing%'`).Scan(&detected); err != nil {
		t.Fatal(err)
	}
	if detected != 1 {
		t.Fatalf("credential stuffing detections = %d, want 1", detected)
	}
	if len(notifier.detections) != 2 || notifier.detections[0] != "brute_force" || notifier.detections[1] != "credential_stuffing" {
		t.Fatalf("security alert notifications = %#v, want brute_force and credential_stuffing alerts", notifier.detections)
	}
}

func TestLoginDetectionSkipsAllowlistedAddresses(t *testing.T) {
	s := newLoginDetectionServer(t)
	lookup, err := middleware.NewAllowlistLookup([]config.AllowlistEntry{{CIDR: "192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	s.allowlistLookup = lookup
	recordFailedLoginAttempts(t, s, "192.0.2.99", bruteForceAttemptThreshold)
	var count int
	if err := s.ServerDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM failed_login_attempts`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("allowlisted attempts persisted: %d", count)
	}
}
