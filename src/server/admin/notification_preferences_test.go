package admin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	serverstore "github.com/webappsgo/redxt/src/server/store"
)

func TestAdminRequiredNotificationDeliveryAndNewLoginDetection(t *testing.T) {
	svc, serverDB := newTestService(t)
	token := seedSetupToken(t, serverDB)
	account, err := svc.CompleteSetup(context.Background(), token, "site-manager", "admin@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	if _, _, err := database.EnsureSecret(context.Background(), serverDB, security.SecretCSRF, security.GenerateSecret); err != nil {
		t.Fatalf("EnsureSecret(CSRF): %v", err)
	}
	other, err := svc.store.CreateAdmin(context.Background(), Admin{Username: "another-manager", Email: "other@example.test", PasswordHash: "hash"})
	if err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	emails := 0
	svc.SetNotificationDelivery("/server/administration", 30, nil, func(_ context.Context, recipient, template string, _ map[string]string) error {
		if recipient != account.Email {
			t.Errorf("email recipient/template = %q/%q", recipient, template)
		}
		emails++
		return nil
	})
	firstToken, _, err := svc.Login(context.Background(), account.Username, "correct horse battery staple", "192.0.2.1", "browser")
	if err != nil {
		t.Fatalf("first Login: %v", err)
	}
	if _, _, err := svc.Login(context.Background(), account.Username, "correct horse battery staple", "192.0.2.1", "browser"); err != nil {
		t.Fatalf("repeat Login: %v", err)
	}
	notifications, err := serverstore.New(svc.store.db).ListNotifications(context.Background(), serverstore.AccountAdmin, account.ID, false)
	if err != nil {
		t.Fatalf("ListNotifications: %v", err)
	}
	if len(notifications) != 1 || notifications[0].Link != "/server/administration/site-manager/security" || emails != 1 {
		t.Fatalf("login alerts = %#v; emails = %d", notifications, emails)
	}
	otherNotifications, err := serverstore.New(svc.store.db).ListNotifications(context.Background(), serverstore.AccountAdmin, other.ID, false)
	if err != nil || len(otherNotifications) != 2 || otherNotifications[0].Title != "Another admin logged in" {
		t.Fatalf("other-admin login notifications = %#v, error = %v", otherNotifications, err)
	}
	if err := svc.Logout(context.Background(), firstToken); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	otherNotifications, err = serverstore.New(svc.store.db).ListNotifications(context.Background(), serverstore.AccountAdmin, other.ID, false)
	logoutFound := false
	for _, notification := range otherNotifications {
		logoutFound = logoutFound || notification.Title == "Another admin logged out"
	}
	if err != nil || len(otherNotifications) != 3 || !logoutFound {
		t.Fatalf("other-admin logout notifications = %#v, error = %v", otherNotifications, err)
	}
	if err := svc.ChangePassword(context.Background(), account.ID, "correct horse battery staple", "Correct horse battery 2!"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	notifications, err = serverstore.New(svc.store.db).ListNotifications(context.Background(), serverstore.AccountAdmin, account.ID, false)
	if err != nil {
		t.Fatalf("ListNotifications after password change: %v", err)
	}
	passwordChangeFound := false
	for _, notification := range notifications {
		passwordChangeFound = passwordChangeFound || notification.Title == "Admin password changed"
	}
	if len(notifications) != 2 || !passwordChangeFound || emails != 2 {
		t.Fatalf("password change alerts = %#v; emails = %d", notifications, emails)
	}
}

func TestAdminNotificationPreferenceDefaultsAndPersistence(t *testing.T) {
	defaults := DefaultAdminNotificationPreferences(map[string]bool{"update_available": false, "backup_failed": false})
	if !defaults.WebUI["login_alert"] || !defaults.Email["login_alert"] || !defaults.WebUI["admin_login"] || !defaults.WebUI["admin_logout"] || defaults.Email["backup_failed"] || defaults.Email["update_available"] {
		t.Fatalf("preference defaults do not apply required and server event defaults: %#v", defaults)
	}
	defaults.WebUI["backup_complete"] = false
	defaults.Email["backup_complete"] = true
	raw, err := PersistedAdminNotificationPreferences(defaults)
	if err != nil {
		t.Fatalf("PersistedAdminNotificationPreferences: %v", err)
	}
	var stored map[string]map[string]bool
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("decode stored preferences: %v", err)
	}
	if _, exists := stored["webui"]["login_alert"]; exists {
		t.Fatal("required event was stored instead of synthesized")
	}
	loaded, err := MergeAdminNotificationPreferences(raw, map[string]bool{"update_available": false})
	if err != nil {
		t.Fatalf("MergeAdminNotificationPreferences: %v", err)
	}
	if loaded.WebUI["backup_complete"] || !loaded.Email["backup_complete"] || !loaded.WebUI["login_alert"] || loaded.Email["update_available"] {
		t.Fatalf("merged preferences = %#v", loaded)
	}
}

func TestAdminSecurityAlertNotifiesAllEnabledAdmins(t *testing.T) {
	svc, serverDB := newTestService(t)
	token := seedSetupToken(t, serverDB)
	primary, err := svc.CompleteSetup(context.Background(), token, "primary-alert-admin", "primary@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	other, err := svc.store.CreateAdmin(context.Background(), Admin{Username: "secondary-alert-admin", Email: "secondary@example.test", PasswordHash: "hash"})
	if err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	var recipients []string
	svc.SetNotificationDelivery("/server/administration", 30, nil, func(_ context.Context, recipient, template string, values map[string]string) error {
		if template != "security_alert" || values["event"] != "brute_force" || values["ip"] != "203.0.113.50" {
			t.Errorf("security alert email = recipient %q template %q values %#v", recipient, template, values)
		}
		recipients = append(recipients, recipient)
		return nil
	})
	svc.NotifySecurityAlert(context.Background(), "brute_force", map[string]any{
		"severity": "medium", "ip": "203.0.113.50", "attempt_count": 10,
	})
	if len(recipients) != 2 || recipients[0] != primary.Email || recipients[1] != other.Email {
		t.Fatalf("security alert recipients = %#v", recipients)
	}
	for _, account := range []Admin{primary, other} {
		notifications, err := serverstore.New(svc.store.db).ListNotifications(context.Background(), serverstore.AccountAdmin, account.ID, false)
		if err != nil {
			t.Fatalf("ListNotifications(%d): %v", account.ID, err)
		}
		if len(notifications) != 1 || notifications[0].Title != "Automated security alert: brute_force" || !strings.Contains(notifications[0].Body, "203.0.113.50") {
			t.Errorf("admin %d security notifications = %#v", account.ID, notifications)
		}
	}
}

func TestAdminBackupNotificationDelivery(t *testing.T) {
	svc, serverDB := newTestService(t)
	token := seedSetupToken(t, serverDB)
	account, err := svc.CompleteSetup(context.Background(), token, "backup-manager", "backup@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	svc.SetNotificationDelivery("/server/administration", 30, nil, nil)

	svc.NotifyBackupResult(context.Background(), true, "redxt-full.tar.gz")
	svc.NotifyBackupResult(context.Background(), false, "")
	notifications, err := serverstore.New(svc.store.db).ListNotifications(context.Background(), serverstore.AccountAdmin, account.ID, false)
	if err != nil {
		t.Fatalf("ListNotifications: %v", err)
	}
	if len(notifications) != 2 {
		t.Fatalf("backup notifications = %#v, want completion and failure", notifications)
	}
	events := map[string]bool{}
	for _, notification := range notifications {
		events[notification.Title] = true
		if notification.Link != "/server/administration/backup-manager/backup" {
			t.Errorf("backup notification link = %q", notification.Link)
		}
	}
	if !events["Backup complete"] || !events["Backup failed"] {
		t.Fatalf("backup notification titles = %#v", events)
	}
}

func TestAdminUpdateFailureNotificationIncludesVersionsAndFailureDetails(t *testing.T) {
	svc, serverDB := newTestService(t)
	token := seedSetupToken(t, serverDB)
	account, err := svc.CompleteSetup(context.Background(), token, "update-manager", "update@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	var emailValues map[string]string
	svc.SetNotificationDelivery("/server/administration", 30, nil, func(_ context.Context, recipient, template string, values map[string]string) error {
		if recipient != account.Email || template != "update_failed" {
			t.Errorf("update failure email recipient/template = %q/%q", recipient, template)
		}
		emailValues = values
		return nil
	})
	svc.NotifyUpdateFailure(context.Background(), "v1.2.3", "v1.2.4", "readiness", "candidate_did_not_reach_readiness")
	notifications, err := serverstore.New(svc.store.db).ListNotifications(context.Background(), serverstore.AccountAdmin, account.ID, false)
	if err != nil {
		t.Fatalf("ListNotifications: %v", err)
	}
	if len(notifications) != 1 || notifications[0].Title != "Update failed" || !strings.Contains(notifications[0].Body, "v1.2.3") || !strings.Contains(notifications[0].Body, "v1.2.4") || !strings.Contains(notifications[0].Body, "readiness") {
		t.Fatalf("update failure notification = %#v", notifications)
	}
	if emailValues["version"] != "v1.2.3 -> v1.2.4" || emailValues["stage"] != "readiness" || emailValues["reason"] != "candidate_did_not_reach_readiness" {
		t.Fatalf("update failure email values = %#v", emailValues)
	}
}

func TestAdminServerLifecycleNotificationPreferences(t *testing.T) {
	svc, serverDB := newTestService(t)
	token := seedSetupToken(t, serverDB)
	account, err := svc.CompleteSetup(context.Background(), token, "lifecycle-manager", "lifecycle@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	svc.SetNotificationDelivery("/server/administration", 30, nil, nil)
	prefs, err := svc.NotificationPreferences(context.Background(), account.ID, nil)
	if err != nil {
		t.Fatalf("NotificationPreferences: %v", err)
	}
	prefs.WebUI["startup"] = true
	prefs.WebUI["shutdown"] = true
	if err := svc.SaveNotificationPreferences(context.Background(), account.ID, prefs); err != nil {
		t.Fatalf("SaveNotificationPreferences: %v", err)
	}

	svc.NotifyServerLifecycle(context.Background(), true)
	svc.NotifyServerLifecycle(context.Background(), false)
	notifications, err := serverstore.New(svc.store.db).ListNotifications(context.Background(), serverstore.AccountAdmin, account.ID, false)
	if err != nil {
		t.Fatalf("ListNotifications: %v", err)
	}
	events := map[string]bool{}
	for _, notification := range notifications {
		events[notification.Title] = true
	}
	if !events["Server started"] || !events["Server stopped"] {
		t.Fatalf("lifecycle notification titles = %#v", events)
	}
}

func TestAdminSchedulerFailureNotificationDelivery(t *testing.T) {
	svc, serverDB := newTestService(t)
	token := seedSetupToken(t, serverDB)
	account, err := svc.CompleteSetup(context.Background(), token, "scheduler-manager", "scheduler@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	emailed := false
	svc.SetNotificationDelivery("/server/administration", 30, nil, func(_ context.Context, recipient, template string, values map[string]string) error {
		emailed = recipient == account.Email && template == "scheduler_error" && values["task_name"] == "backup_daily"
		return nil
	})

	svc.NotifySchedulerFailure(context.Background(), "backup_daily")
	notifications, err := serverstore.New(svc.store.db).ListNotifications(context.Background(), serverstore.AccountAdmin, account.ID, false)
	if err != nil {
		t.Fatalf("ListNotifications: %v", err)
	}
	if len(notifications) != 1 || notifications[0].Title != "Scheduled task failed" || !strings.Contains(notifications[0].Body, "backup_daily") {
		t.Fatalf("scheduler notifications = %#v", notifications)
	}
	if !emailed {
		t.Fatal("scheduler_error email was not sent with the task name")
	}
}

func TestAdminNotificationPreferencePatchRejectsUnknownAndRequiredChanges(t *testing.T) {
	current := DefaultAdminNotificationPreferences(nil)
	disable := false
	for _, patch := range []map[string]map[string]*bool{
		{"webui": {"unknown": &disable}},
		{"webui": {"password_changed": &disable}},
		{"webpush": {"backup_complete": &disable}},
		{"email": {"backup_complete": nil}},
	} {
		if _, err := ApplyAdminNotificationPreferencePatch(current, patch); err == nil {
			t.Errorf("ApplyAdminNotificationPreferencePatch(%#v) accepted invalid preferences", patch)
		}
	}
	updated, err := ApplyAdminNotificationPreferencePatch(current, map[string]map[string]*bool{"webui": {"backup_complete": &disable}})
	if err != nil {
		t.Fatalf("ApplyAdminNotificationPreferencePatch: %v", err)
	}
	if updated.WebUI["backup_complete"] {
		t.Fatal("patch did not disable optional WebUI event")
	}
}
