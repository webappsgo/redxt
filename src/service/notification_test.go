package service

import (
	"context"
	"testing"

	"github.com/webappsgo/redxt/src/server/model"
)

func TestNotifyUserEventHonorsWebUIPreferenceAndSendsRequiredEmail(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "notification-event")
	ctx := context.Background()
	var emailed string
	svc.userNotificationEmail = func(_ context.Context, recipient, name string, vars map[string]string) error {
		emailed = recipient + ":" + name + ":" + vars["method"]
		return nil
	}

	svc.notifyUserEvent(ctx, account.ID, "password_changed", "Password changed", "Changed", "/users/settings/security", "password_changed", map[string]string{"method": "direct"})
	items, err := svc.UserNotifications(ctx, account.ID, false)
	if err != nil {
		t.Fatalf("UserNotifications: %v", err)
	}
	if len(items) != 1 || items[0].Title != "Password changed" {
		t.Fatalf("required event notifications = %#v, want one WebUI notification", items)
	}
	if emailed != account.Email+":password_changed:direct" {
		t.Fatalf("required event email = %q", emailed)
	}

	prefs := model.DefaultUserNotificationPreferences()
	prefs.WebUI["profile_updated"] = false
	if err := svc.SaveUserNotificationPreferences(ctx, account.ID, prefs); err != nil {
		t.Fatalf("SaveUserNotificationPreferences: %v", err)
	}
	svc.notifyUserEvent(ctx, account.ID, "profile_updated", "Profile updated", "Changed", "/users/settings/profile", "", nil)
	items, err = svc.UserNotifications(ctx, account.ID, false)
	if err != nil {
		t.Fatalf("UserNotifications after optional event: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("optional event ignored disabled preference: got %d notifications", len(items))
	}
}

func TestNotifyUserAPILoginIfNewUsesLoginAlertPreferences(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "notification-api-login")
	ctx := context.Background()
	if _, _, err := svc.openSession(ctx, account.ID, "192.0.2.10", "existing-device", false); err != nil {
		t.Fatalf("open existing session: %v", err)
	}
	var emailed string
	svc.userNotificationEmail = func(_ context.Context, recipient, name string, vars map[string]string) error {
		emailed = recipient + ":" + name + ":" + vars["ip"]
		return nil
	}

	svc.NotifyUserAPILoginIfNew(ctx, account.ID, "192.0.2.11", "existing-device")
	items, err := svc.UserNotifications(ctx, account.ID, false)
	if err != nil {
		t.Fatalf("UserNotifications: %v", err)
	}
	if len(items) != 1 || items[0].Title != "New login detected" {
		t.Fatalf("API login notifications = %#v, want one login alert", items)
	}
	if emailed != account.Email+":login_alert:192.0.2.11" {
		t.Fatalf("API login alert email = %q", emailed)
	}
}
