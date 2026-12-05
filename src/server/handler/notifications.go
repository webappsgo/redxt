package handler

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
)

func (h *Handler) apiNotifications(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	unreadOnly := false
	if raw := r.URL.Query().Get("unread"); raw != "" {
		var err error
		unreadOnly, err = strconv.ParseBool(raw)
		if err != nil {
			badRequest(w)
			return
		}
	}
	items, err := h.svc.UserNotifications(r.Context(), caller.UserID, unreadOnly)
	if err != nil {
		sendErr(w, err)
		return
	}
	for i := range items {
		items[i].Read = !items[i].ReadAt.IsZero()
	}
	sendOK(w, items)
}

func (h *Handler) apiMarkNotificationRead(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	id := r.PathValue("notification_id")
	if err := h.svc.MarkUserNotificationRead(r.Context(), caller.UserID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"read": true})
}

func (h *Handler) apiMarkAllNotificationsRead(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if err := h.svc.MarkAllUserNotificationsRead(r.Context(), caller.UserID); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"read": true})
}

func (h *Handler) apiClearNotifications(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if err := h.svc.ClearUserNotifications(r.Context(), caller.UserID); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"cleared": true})
}

func (h *Handler) webNotifications(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.webUser(w, r)
	if !ok {
		return
	}
	items, err := h.svc.UserNotifications(r.Context(), caller.UserID, false)
	if err != nil {
		h.renderErr(w, r, "message", "Notifications", messageData{}, err)
		return
	}
	count, err := h.svc.UserUnreadNotificationCount(r.Context(), caller.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Notifications", messageData{}, err)
		return
	}
	p := h.page(w, r, "Notifications", nil)
	p.NotificationCenter = h.userNotificationCenter(p.Language, p.CSRF, items, count)
	if err := h.templates.Render(w, http.StatusOK, "notifications", p); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

func (h *Handler) webMarkNotificationRead(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	if err := h.svc.MarkUserNotificationRead(r.Context(), caller.UserID, r.PathValue("notification_id")); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	redirect(w, r, "/users/notifications")
}

func (h *Handler) webMarkAllNotificationsRead(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	if err := h.svc.MarkAllUserNotificationsRead(r.Context(), caller.UserID); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	redirect(w, r, "/users/notifications")
}

func (h *Handler) webClearNotifications(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	if err := h.svc.ClearUserNotifications(r.Context(), caller.UserID); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	redirect(w, r, "/users/notifications")
}

func (h *Handler) userNotificationCenter(lang, csrf string, items []model.Notification, unread int) template.NotificationCenter {
	center := template.NotificationCenter{
		Enabled: true, UnreadCount: unread, ListURL: "/users/notifications",
		ReadAllURL: "/users/notifications/read-all", ClearURL: "/users/notifications/clear", CSRF: csrf,
		Items: make([]template.NotificationItem, 0, len(items)),
	}
	for _, item := range items {
		readURL := ""
		if item.Unread() {
			readURL = "/users/notifications/" + item.ID + "/read"
		}
		center.Items = append(center.Items, template.NotificationItem{
			ID: item.ID, Type: item.Level, Title: item.Title, Message: item.Body,
			Link: item.Link, Read: !item.Unread(), CreatedAtISO: item.CreatedAt.Format(time.RFC3339),
			CreatedAtText: template.RelativeTime(lang, item.CreatedAt),
			MarkReadURL:   readURL,
		})
	}
	return center
}
