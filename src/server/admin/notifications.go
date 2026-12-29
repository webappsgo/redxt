package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/server/model"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
)

var adminNotificationEventOrder = []string{
	"login_alert", "two_factor_changed", "password_changed", "token_regenerated", "security_alert",
	"ssl_expiring", "ssl_renewed", "ssl_renewal_failed", "disk_low", "update_available", "update_installed", "update_failed", "update_staged", "startup", "shutdown", "database_error", "database_recovered",
	"backup_complete", "backup_failed", "scheduler_error", "scheduler_manual_run", "admin_login", "admin_logout",
}

func adminNotificationRows(lang string, prefs NotificationPreferences) []NotificationPreferenceRow {
	rows := make([]NotificationPreferenceRow, 0, len(adminNotificationEventOrder))
	for _, event := range adminNotificationEventOrder {
		label := i18n.Translate(lang, "notifications.events."+event)
		category := "security"
		required := requiredAdminNotificationEvents[event]
		if definition, exists := optionalAdminNotificationEvents[event]; exists {
			category = definition.category
		}
		rows = append(rows, NotificationPreferenceRow{
			Event: event, Label: label, Category: i18n.Translate(lang, "notifications.categories."+category),
			WebUI: prefs.WebUI[event], Email: prefs.Email[event], Required: required,
		})
	}
	return rows
}

func (h *Handler) notificationPreferencesPage(w http.ResponseWriter, r *http.Request) {
	current, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	lang := requestLanguage(h.config, w, r)
	title := i18n.Translate(lang, "notifications.preferences_title")
	prefs, err := h.svc.NotificationPreferences(r.Context(), current.ID, h.config.Server.Notifications.Email.Events)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminnotificationpreferences", title, nil, i18n.Translate(lang, "admin_panel.server_error"))
		return
	}
	p := h.page(w, r, title, struct{ Rows []NotificationPreferenceRow }{Rows: adminNotificationRows(lang, prefs)})
	if r.URL.Query().Get("saved") == "1" {
		p.Notice = i18n.Translate(lang, "admin_preferences.saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminnotificationpreferences", p); err != nil {
		http.Error(w, i18n.Translate(lang, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) saveNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	current, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "adminnotificationpreferences", h.translate(w, r, "notifications.preferences_title"), nil, h.translate(w, r, "admin_preferences.validation_error"))
		return
	}
	prefs, err := h.svc.NotificationPreferences(r.Context(), current.ID, h.config.Server.Notifications.Email.Events)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminnotificationpreferences", h.translate(w, r, "notifications.preferences_title"), nil, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	for key := range r.PostForm {
		if key == "csrf_token" {
			continue
		}
		parts := strings.SplitN(key, ".", 2)
		if len(parts) != 2 || (parts[0] != "webui" && parts[0] != "email") {
			h.renderErr(w, r, http.StatusBadRequest, "adminnotificationpreferences", h.translate(w, r, "notifications.preferences_title"), struct{ Rows []NotificationPreferenceRow }{adminNotificationRows(requestLanguage(h.config, w, r), prefs)}, h.translate(w, r, "admin_preferences.validation_error"))
			return
		}
		if requiredAdminNotificationEvents[parts[1]] {
			h.renderErr(w, r, http.StatusBadRequest, "adminnotificationpreferences", h.translate(w, r, "notifications.preferences_title"), struct{ Rows []NotificationPreferenceRow }{adminNotificationRows(requestLanguage(h.config, w, r), prefs)}, h.translate(w, r, "admin_preferences.validation_error"))
			return
		}
		if _, exists := optionalAdminNotificationEvents[parts[1]]; !exists || formValue(r, key) != "true" {
			if _, exists := optionalAdminNotificationEvents[parts[1]]; !exists || formValue(r, key) != "" {
				h.renderErr(w, r, http.StatusBadRequest, "adminnotificationpreferences", h.translate(w, r, "notifications.preferences_title"), struct{ Rows []NotificationPreferenceRow }{adminNotificationRows(requestLanguage(h.config, w, r), prefs)}, h.translate(w, r, "admin_preferences.validation_error"))
				return
			}
		}
	}
	for event := range optionalAdminNotificationEvents {
		if requiredAdminNotificationEvents[event] {
			continue
		}
		prefs.WebUI[event] = formValue(r, "webui."+event) == "true"
		prefs.Email[event] = formValue(r, "email."+event) == "true"
	}
	if err := h.svc.SaveNotificationPreferences(r.Context(), current.ID, prefs); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "adminnotificationpreferences", h.translate(w, r, "notifications.preferences_title"), struct{ Rows []NotificationPreferenceRow }{adminNotificationRows(requestLanguage(h.config, w, r), prefs)}, h.translate(w, r, "admin_preferences.validation_error"))
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/"+url.PathEscape(current.Username)+"/notifications/preferences?saved=1")
}

func (h *Handler) apiNotificationPreferences(w http.ResponseWriter, r *http.Request, operatorTokenHash string) {
	auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
	if !ok {
		return
	}
	account, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
	if auth.operator || auth.adminID < 1 || err != nil || account.Username != r.PathValue("admin_username") {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if r.Method == http.MethodGet {
		prefs, readErr := h.svc.NotificationPreferences(r.Context(), account.ID, h.config.Server.Notifications.Email.Events)
		if readErr != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, prefs)
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if auth.scope == "read" {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	var patch map[string]map[string]*bool
	if err = decoder.Decode(&patch); err != nil || patch == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var extra any
	if err = decoder.Decode(&extra); err != io.EOF {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	prefs, err := h.svc.NotificationPreferences(r.Context(), account.ID, h.config.Server.Notifications.Email.Events)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	updated, err := ApplyAdminNotificationPreferencePatch(prefs, patch)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	if err = h.svc.SaveNotificationPreferences(r.Context(), account.ID, updated); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	_ = apierror.SendOK(w, updated)
}

func (h *Handler) notificationsPage(w http.ResponseWriter, r *http.Request) {
	current, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	store := serverstore.New(h.svc.store.db)
	items, err := store.ListNotifications(r.Context(), serverstore.AccountAdmin, current.ID, false)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminnotifications", h.translate(w, r, "notifications.title"), nil, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	count, err := store.UnreadNotificationCount(r.Context(), serverstore.AccountAdmin, current.ID)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminnotifications", h.translate(w, r, "notifications.title"), nil, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	p := h.page(w, r, h.translate(w, r, "notifications.title"), nil)
	p.NotificationCenter = adminNotificationCenter(p.Language, h.config.AdminBasePath(), current.Username, p.CSRF, items, count)
	if err := h.templates.Render(w, http.StatusOK, "adminnotifications", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) webNotificationsWS(w http.ResponseWriter, r *http.Request) {
	current, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	var overlays []string
	if h.overlayAddresses != nil {
		onion, i2p := h.overlayAddresses()
		overlays = append(overlays, onion, i2p)
	}
	if h.publicURLs == nil || !h.publicURLs.IsOwnOrigin(r.Header.Get("Origin"), r, overlays...) {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}
	h.notificationWS.Serve(w, r, serverstore.New(h.svc.store.db), serverstore.AccountAdmin, current.ID)
}

func (h *Handler) apiNotifications(w http.ResponseWriter, r *http.Request, operatorTokenHash string) {
	auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
	if !ok {
		return
	}
	account, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
	if auth.operator || auth.adminID < 1 || err != nil || account.Username != r.PathValue("admin_username") {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/notifications/ws") {
		h.notificationWS.Serve(w, r, serverstore.New(h.svc.store.db), serverstore.AccountAdmin, account.ID)
		return
	}
	if r.Method != http.MethodGet && auth.scope == "read" {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	store := serverstore.New(h.svc.store.db)
	switch {
	case r.Method == http.MethodGet && r.PathValue("notification_id") == "":
		unreadOnly := false
		if raw := r.URL.Query().Get("unread"); raw != "" {
			value, err := config.ParseBool(raw, false)
			if err != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			unreadOnly = value
		}
		items, listErr := store.ListNotifications(r.Context(), serverstore.AccountAdmin, account.ID, unreadOnly)
		if listErr != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		for i := range items {
			items[i].Read = !items[i].ReadAt.IsZero()
		}
		_ = apierror.SendOK(w, items)
	case r.Method == http.MethodDelete && r.PathValue("notification_id") == "":
		if err := store.ClearNotifications(r.Context(), serverstore.AccountAdmin, account.ID); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, map[string]bool{"cleared": true})
	case r.Method == http.MethodPost && r.PathValue("notification_id") != "":
		if err := store.MarkNotificationRead(r.Context(), serverstore.AccountAdmin, account.ID, r.PathValue("notification_id")); err != nil {
			if errors.Is(err, serverstore.ErrNotFound) {
				_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
				return
			}
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, map[string]bool{"read": true})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/read-all"):
		if err := store.MarkAllNotificationsRead(r.Context(), serverstore.AccountAdmin, account.ID); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, map[string]bool{"read": true})
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) markNotificationRead(w http.ResponseWriter, r *http.Request) {
	current, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.bad_request"), http.StatusBadRequest)
		return
	}
	err := serverstore.New(h.svc.store.db).MarkNotificationRead(r.Context(), serverstore.AccountAdmin, current.ID, r.PathValue("notification_id"))
	if errors.Is(err, serverstore.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	redirect(w, r, h.adminNotificationPath(current.Username))
}

func (h *Handler) markAllNotificationsRead(w http.ResponseWriter, r *http.Request) {
	current, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.bad_request"), http.StatusBadRequest)
		return
	}
	if err := serverstore.New(h.svc.store.db).MarkAllNotificationsRead(r.Context(), serverstore.AccountAdmin, current.ID); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	redirect(w, r, h.adminNotificationPath(current.Username))
}

func (h *Handler) clearNotifications(w http.ResponseWriter, r *http.Request) {
	current, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.bad_request"), http.StatusBadRequest)
		return
	}
	if err := serverstore.New(h.svc.store.db).ClearNotifications(r.Context(), serverstore.AccountAdmin, current.ID); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	redirect(w, r, h.adminNotificationPath(current.Username))
}

func (h *Handler) confirmClearNotifications(w http.ResponseWriter, r *http.Request) {
	current, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	p := h.page(w, r, h.translate(w, r, "notifications.title"), nil)
	p.NotificationCenter = adminNotificationCenter(p.Language, h.config.AdminBasePath(), current.Username, p.CSRF, nil, 0)
	p.NotificationCenter.ConfirmClear = true
	if err := h.templates.Render(w, http.StatusOK, "adminnotifications", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) adminNotificationPath(username string) string {
	return h.config.AdminBasePath() + "/" + username + "/notifications"
}

func adminNotificationCenter(lang, base, username, csrf string, items []model.Notification, unread int) template.NotificationCenter {
	path := base + "/" + username + "/notifications"
	center := template.NotificationCenter{
		Enabled: true, UnreadCount: unread, ListURL: path, ReadAllURL: path + "/read-all",
		ClearURL: path + "/clear", WSURL: path + "/ws", CSRF: csrf,
		Items: make([]template.NotificationItem, 0, len(items)),
	}
	for _, item := range items {
		link := item.Link
		if !serverstore.ValidNotificationLink(link) {
			link = ""
		}
		readURL := ""
		if item.Unread() {
			readURL = path + "/" + item.ID + "/read"
		}
		center.Items = append(center.Items, template.NotificationItem{
			ID: item.ID, Type: item.Level, Title: item.Title, Message: item.Body, Link: link,
			Read: !item.Unread(), CreatedAtISO: item.CreatedAt.Format(time.RFC3339),
			CreatedAtText: template.RelativeTime(lang, item.CreatedAt), MarkReadURL: readURL,
		})
	}
	return center
}
