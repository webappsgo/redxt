package service

import (
	"context"
	"fmt"
	"time"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
)

// notifyUserEvent applies the saved channel preferences to one user event.
// Notification delivery failures do not undo the account change that triggered it.
func (s *Service) notifyUserEvent(ctx context.Context, userID int64, event, title, body, link, emailTemplate string, vars map[string]string) {
	prefs, err := s.UserNotificationPreferences(ctx, userID)
	if err != nil {
		return
	}
	if prefs.WebUI[event] {
		_, _ = s.NotifyUser(ctx, userID, model.Notification{
			Level: "warning", Title: title, Body: body, Link: link,
		})
	}
	if emailTemplate == "" || !prefs.Email[event] || s.userNotificationEmail == nil {
		return
	}
	account, err := s.User(ctx, userID)
	if err != nil {
		return
	}
	recipient := account.NotificationEmail
	if recipient == "" {
		recipient = account.Email
	}
	if recipient == "" {
		return
	}
	if vars == nil {
		vars = make(map[string]string)
	}
	vars["recipient_username"] = account.Username
	vars["recipient_email"] = recipient
	_ = s.userNotificationEmail(ctx, recipient, emailTemplate, vars)
}

func recoveryNotificationText(remaining int) string {
	return fmt.Sprintf("%d recovery keys remain.", remaining)
}

func (s *Service) notifyUserLoginIfNew(ctx context.Context, userID int64, currentSessionID, ip, userAgent string) {
	sessions, err := s.store.ListSessions(ctx, userID)
	if err != nil {
		return
	}
	seenIP, seenDevice := false, false
	for _, session := range sessions {
		if session.ID == currentSessionID {
			continue
		}
		seenIP = seenIP || session.IP == ip
		seenDevice = seenDevice || session.UserAgent == userAgent
	}
	if seenIP && seenDevice {
		return
	}
	s.notifyUserEvent(ctx, userID, "login_alert", "New login detected", "Your account was accessed from a new IP address or device.", "/users/security", "login_alert", map[string]string{
		"ip": ip, "device": userAgent, "location": "", "time": s.now().Format(time.RFC1123),
	})
}

// NotifyUserAPILoginIfNew applies the required login-alert event to a
// successfully authenticated API login, which does not create a browser
// session row.
func (s *Service) NotifyUserAPILoginIfNew(ctx context.Context, userID int64, ip, userAgent string) {
	s.notifyUserLoginIfNew(ctx, userID, "", ip, userAgent)
}

// NotifyUser persists an in-app notification for one regular user.
func (s *Service) NotifyUser(ctx context.Context, userID int64, n model.Notification) (model.Notification, error) {
	n.OwnerID = userID
	return s.store.CreateNotification(ctx, store.AccountUser, n, s.config.Server.Notifications.RetentionDays)
}

// UserNotifications returns one regular user's notification history.
func (s *Service) UserNotifications(ctx context.Context, userID int64, unreadOnly bool) ([]model.Notification, error) {
	return s.store.ListNotifications(ctx, store.AccountUser, userID, unreadOnly)
}

// UserNotificationsPage returns a bounded notification page with its filtered total.
func (s *Service) UserNotificationsPage(ctx context.Context, userID int64, unreadOnly bool, limit, offset int) ([]model.Notification, int, error) {
	return s.store.ListNotificationsPage(ctx, store.AccountUser, userID, unreadOnly, limit, offset)
}

// UserUnreadNotificationCount returns the unread center count for one user.
func (s *Service) UserUnreadNotificationCount(ctx context.Context, userID int64) (int, error) {
	return s.store.UnreadNotificationCount(ctx, store.AccountUser, userID)
}

// MarkUserNotificationRead acknowledges one notification owned by userID.
func (s *Service) MarkUserNotificationRead(ctx context.Context, userID int64, id string) error {
	return s.store.MarkNotificationRead(ctx, store.AccountUser, userID, id)
}

// MarkAllUserNotificationsRead acknowledges a user's unread notifications.
func (s *Service) MarkAllUserNotificationsRead(ctx context.Context, userID int64) error {
	return s.store.MarkAllNotificationsRead(ctx, store.AccountUser, userID)
}

// ClearUserNotifications removes one user's notification center entries.
func (s *Service) ClearUserNotifications(ctx context.Context, userID int64) error {
	return s.store.ClearNotifications(ctx, store.AccountUser, userID)
}
