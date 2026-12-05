package admin

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/server/model"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
)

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
			value, parseErr := strconv.ParseBool(raw)
			if parseErr != nil {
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

func (h *Handler) adminNotificationPath(username string) string {
	return h.config.AdminBasePath() + "/" + username + "/notifications"
}

func adminNotificationCenter(lang, base, username, csrf string, items []model.Notification, unread int) template.NotificationCenter {
	path := base + "/" + username + "/notifications"
	center := template.NotificationCenter{
		Enabled: true, UnreadCount: unread, ListURL: path, ReadAllURL: path + "/read-all",
		ClearURL: path + "/clear", CSRF: csrf, Items: make([]template.NotificationItem, 0, len(items)),
	}
	for _, item := range items {
		readURL := ""
		if item.Unread() {
			readURL = path + "/" + item.ID + "/read"
		}
		center.Items = append(center.Items, template.NotificationItem{
			ID: item.ID, Type: item.Level, Title: item.Title, Message: item.Body, Link: item.Link,
			Read: !item.Unread(), CreatedAtISO: item.CreatedAt.Format(time.RFC3339),
			CreatedAtText: template.RelativeTime(lang, item.CreatedAt), MarkReadURL: readURL,
		})
	}
	return center
}
