package admin

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/notify"
	"github.com/webappsgo/redxt/src/server/model"
	serverstore "github.com/webappsgo/redxt/src/server/store"
)

func (s *Service) notifyAdminEvent(ctx context.Context, adminID int64, event, title, body, page, emailTemplate string, values map[string]string) {
	prefs, err := s.NotificationPreferences(ctx, adminID, s.notificationDefaults)
	if err != nil {
		return
	}
	link := ""
	if page != "" && s.adminBasePath != "" {
		link = s.adminBasePath + "/" + url.PathEscape(mustAdminUsername(ctx, s.store, adminID)) + page
	}
	if prefs.WebUI[event] {
		_, _ = serverstore.New(s.store.db).CreateNotification(ctx, serverstore.AccountAdmin, model.Notification{
			OwnerID: adminID, Level: "security", Title: title, Body: body, Link: link,
		}, s.notificationRetention)
	}
	if emailTemplate == "" || !prefs.Email[event] || s.notificationEmail == nil {
		return
	}
	account, err := s.store.AdminByID(ctx, adminID)
	if err != nil || account.Email == "" {
		return
	}
	if values == nil {
		values = make(map[string]string)
	}
	values["recipient_username"] = account.Username
	values["recipient_email"] = account.Email
	values["ip"] = valuesOr(values, "ip", "Unknown")
	values["device"] = valuesOr(values, "device", "Unknown")
	values["location"] = valuesOr(values, "location", "Unknown")
	values["time"] = valuesOr(values, "time", time.Now().UTC().Format(time.RFC1123))
	values["timestamp"] = valuesOr(values, "timestamp", time.Now().UTC().Format(time.RFC1123))
	_ = s.notificationEmail(ctx, account.Email, emailTemplate, values)
}

func valuesOr(values map[string]string, key, fallback string) string {
	if value := values[key]; value != "" {
		return value
	}
	return fallback
}

func mustAdminUsername(ctx context.Context, store *Store, adminID int64) string {
	account, err := store.AdminByID(ctx, adminID)
	if err != nil {
		return ""
	}
	return account.Username
}

func (s *Service) notifyAdminLoginIfNew(ctx context.Context, adminID int64, currentHash, ip, agent string) {
	sessions, err := s.store.ListSessions(ctx, adminID)
	if err != nil {
		return
	}
	s.notifyOtherAdmins(ctx, adminID, "admin_login", "Another admin logged in", "Another server administrator signed in.")
	seenIP, seenDevice := false, false
	for _, session := range sessions {
		if session.Hash == currentHash {
			continue
		}
		seenIP = seenIP || session.IP == ip
		seenDevice = seenDevice || session.UserAgent == agent
	}
	if seenIP && seenDevice {
		return
	}
	s.notifyAdminWebhook(ctx, "login_alert", "New admin login detected", "An administrator signed in from a new IP address or device.", "warning", "")
	s.notifyAdminEvent(ctx, adminID, "login_alert", "New admin login detected", "Your admin account was accessed from a new IP address or device.", "/security", "login_alert", map[string]string{
		"ip": ip, "device": agent, "location": "", "time": time.Now().UTC().Format(time.RFC1123),
	})
}

func (s *Service) notifyOtherAdmins(ctx context.Context, actorID int64, event, title, body string) {
	s.notifyAdminWebhook(ctx, event, title, body, "info", "")
	ids, err := s.store.EnabledAdminIDs(ctx)
	if err != nil {
		return
	}
	for _, adminID := range ids {
		if adminID == actorID {
			continue
		}
		s.notifyAdminEvent(ctx, adminID, event, title, body, "/notifications", "", nil)
	}
}

func (s *Service) notifyAdminWebhook(ctx context.Context, event, subject, body, severity, trackingID string) {
	if s == nil || s.notificationWebhook == nil {
		return
	}
	_ = s.notificationWebhook(ctx, notify.WebhookEvent{
		Role: "admin", Event: event, Subject: subject, Body: body, Severity: severity,
		Timestamp: time.Now().UTC(), Tracking: trackingID,
	})
}

// NotifyBackupResult delivers one backup completion or failure to enabled
// administrators using each administrator's saved channel preferences.
func (s *Service) NotifyBackupResult(ctx context.Context, succeeded bool, filename string) {
	event, title, body := "backup_failed", "Backup failed", "The backup operation failed; review the server logs and backup status."
	if succeeded {
		event, title, body = "backup_complete", "Backup complete", "A backup completed successfully."
	}
	if filename != "" {
		body += " File: " + filename
	}
	severity := "critical"
	if succeeded {
		severity = "info"
	}
	webhookBody := "A backup operation failed. Review backup status in the admin panel."
	if succeeded {
		webhookBody = "A backup operation completed successfully."
	}
	s.notifyAdminWebhook(ctx, event, title, webhookBody, severity, "")
	ids, err := s.store.EnabledAdminIDs(ctx)
	if err != nil {
		return
	}
	for _, adminID := range ids {
		s.notifyAdminEvent(ctx, adminID, event, title, body, "/backup", "", nil)
	}
}

// NotifyUpdateFailure delivers an update rollback notice using each enabled
// administrator's saved web and email preferences.
func (s *Service) NotifyUpdateFailure(ctx context.Context, previousVersion, attemptedVersion, failureStage, reason string) {
	ids, err := s.store.EnabledAdminIDs(ctx)
	if err != nil {
		return
	}
	version := previousVersion + " -> " + attemptedVersion
	body := fmt.Sprintf("Update from %s to %s failed during %s: %s. The previous version remains installed.", previousVersion, attemptedVersion, failureStage, reason)
	s.notifyAdminWebhook(ctx, "update_failed", "Update failed", "An update attempt failed and the previous version remains installed.", "critical", "")
	values := map[string]string{"version": version, "stage": failureStage, "reason": reason}
	for _, adminID := range ids {
		s.notifyAdminEvent(ctx, adminID, "update_failed", "Update failed", body, "/notifications", "update_failed", values)
	}
}

// NotifySecurityAlert delivers an automated security detection to every
// enabled Server Admin through the required security notification channels.
func (s *Service) NotifySecurityAlert(ctx context.Context, detection string, details map[string]any) {
	if strings.TrimSpace(detection) == "" {
		return
	}
	ids, err := s.store.EnabledAdminIDs(ctx)
	if err != nil {
		return
	}
	keys := make([]string, 0, len(details))
	for key := range details {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	values := make(map[string]string, len(keys)+2)
	for _, key := range keys {
		value := fmt.Sprint(details[key])
		lines = append(lines, key+": "+value)
		values[key] = value
	}
	values["event"] = detection
	values["details"] = strings.Join(lines, "\n")
	title := "Automated security alert: " + detection
	body := "The server detected a security condition. Review Security in the admin panel."
	webhookBody := body
	if len(lines) > 0 {
		body += "\n\n" + strings.Join(lines, "\n")
	}
	s.notifyAdminWebhook(ctx, "security_alert", title, webhookBody, "critical", "")
	for _, adminID := range ids {
		s.notifyAdminEvent(ctx, adminID, "security_alert", title, body, "/security", "security_alert", values)
	}
}

// NotifyServerLifecycle delivers a startup or shutdown event according to
// each enabled administrator's saved channel preferences.
func (s *Service) NotifyServerLifecycle(ctx context.Context, started bool) {
	event, title, body := "shutdown", "Server stopped", "The server has shut down."
	if started {
		event, title, body = "startup", "Server started", "The server has started."
	}
	severity := "warning"
	if started {
		severity = "info"
	}
	s.notifyAdminWebhook(ctx, event, title, body, severity, "")
	ids, err := s.store.EnabledAdminIDs(ctx)
	if err != nil {
		return
	}
	for _, adminID := range ids {
		s.notifyAdminEvent(ctx, adminID, event, title, body, "", "", nil)
	}
}

// NotifySchedulerFailure delivers a persistent scheduler failure without
// including backend error details that may reveal paths or configuration.
func (s *Service) NotifySchedulerFailure(ctx context.Context, taskName string) {
	taskName = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(taskName))
	if taskRunes := []rune(taskName); len(taskRunes) > 100 {
		taskName = string(taskRunes[:100])
	}
	body := "A scheduled task failed. Review the scheduler history and server logs."
	if taskName != "" {
		body = "Scheduled task " + taskName + " failed. Review the scheduler history and server logs."
	}
	s.notifyAdminWebhook(ctx, "scheduler_error", "Scheduled task failed", body, "critical", "")
	ids, err := s.store.EnabledAdminIDs(ctx)
	if err != nil {
		return
	}
	for _, adminID := range ids {
		s.notifyAdminEvent(ctx, adminID, "scheduler_error", "Scheduled task failed", body, "/scheduler", "scheduler_error", map[string]string{
			"task_name": taskName,
		})
	}
}

// NotifyDatabaseFailure sends a redacted database outage notification to all enabled administrators.
func (s *Service) NotifyDatabaseFailure(ctx context.Context, since time.Time, message string) {
	s.notifyAdminWebhook(ctx, "database_error", "Database connection problem", "The server cannot reach a configured database.", "critical", "")
	ids, err := s.store.EnabledAdminIDs(ctx)
	if err != nil {
		return
	}
	for _, adminID := range ids {
		s.notifyAdminEvent(ctx, adminID, "database_error", "Database connection problem", "The server cannot reach a configured database.", "/health", "database_error", map[string]string{
			"since": since.UTC().Format(time.RFC3339), "error": message,
		})
	}
}

// NotifyDiskLow alerts enabled administrators when a configured data volume is low on space.
func (s *Service) NotifyDiskLow(ctx context.Context, path string, used int, free uint64, threshold int) {
	ids, err := s.store.EnabledAdminIDs(ctx)
	if err != nil {
		return
	}
	freeText := formatBytes(free)
	body := "Disk space is low on " + path + ": " + strconv.Itoa(used) + "% used."
	s.notifyAdminWebhook(ctx, "disk_low", "Disk space low", "The configured data volume is low on free space.", "warning", "")
	for _, adminID := range ids {
		s.notifyAdminEvent(ctx, adminID, "disk_low", "Disk space low", body, "/health", "disk_low", map[string]string{
			"path": path, "used_percent": strconv.Itoa(used), "free": freeText, "threshold_percent": strconv.Itoa(threshold),
		})
	}
}

func formatBytes(value uint64) string {
	const unit = uint64(1024)
	if value < unit {
		return strconv.FormatUint(value, 10) + " B"
	}
	div, exp := unit, 0
	for n := value / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(value)/float64(div), "KMGTPE"[exp])
}

func (s *Service) notifyAdminTwoFactorChanged(ctx context.Context, adminID int64, enabled bool) {
	state, templateName := "disabled", "2fa_disabled"
	if enabled {
		state, templateName = "enabled", "2fa_enabled"
	}
	s.notifyAdminWebhook(ctx, "two_factor_changed", "Admin two-factor authentication "+state,
		"Two-factor authentication was "+state+" for an admin account.", "info", "")
	s.notifyAdminEvent(ctx, adminID, "two_factor_changed", "Admin two-factor authentication "+state,
		"Two-factor authentication was "+state+" for your admin account.", "/security", templateName, map[string]string{
			"method": state, "timestamp": time.Now().UTC().Format(time.RFC1123),
		})
}
