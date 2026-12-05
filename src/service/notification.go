package service

import (
	"context"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
)

// NotifyUser persists an in-app notification for one regular user.
func (s *Service) NotifyUser(ctx context.Context, userID int64, n model.Notification) (model.Notification, error) {
	n.OwnerID = userID
	return s.store.CreateNotification(ctx, store.AccountUser, n, s.config.Server.Notifications.RetentionDays)
}

// UserNotifications returns one regular user's notification history.
func (s *Service) UserNotifications(ctx context.Context, userID int64, unreadOnly bool) ([]model.Notification, error) {
	return s.store.ListNotifications(ctx, store.AccountUser, userID, unreadOnly)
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
