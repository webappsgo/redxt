package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/config"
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
		unreadOnly, err = config.ParseBool(raw, false)
		if err != nil {
			badRequest(w)
			return
		}
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	items, total, err := h.svc.UserNotificationsPage(r.Context(), caller.UserID, unreadOnly, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	for i := range items {
		items[i].Read = !items[i].ReadAt.IsZero()
	}
	_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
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
	if wantsFrontendJSON(r) {
		h.apiNotifications(w, r)
		return
	}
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

func (h *Handler) webNotificationsWS(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.webUser(w, r)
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
	h.notificationWS.Serve(w, r, userNotificationWSStore{handler: h}, store.AccountUser, caller.UserID)
}

func (h *Handler) apiNotificationsWS(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if !caller.Token {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}
	h.notificationWS.Serve(w, r, userNotificationWSStore{handler: h}, store.AccountUser, caller.UserID)
}

type userNotificationWSStore struct {
	handler *Handler
}

func (s userNotificationWSStore) ListNotifications(ctx context.Context, ownerType string, ownerID int64, unreadOnly bool) ([]model.Notification, error) {
	return s.handler.svc.UserNotifications(ctx, ownerID, unreadOnly)
}

func (s userNotificationWSStore) UnreadNotificationCount(ctx context.Context, ownerType string, ownerID int64) (int, error) {
	return s.handler.svc.UserUnreadNotificationCount(ctx, ownerID)
}

func (s userNotificationWSStore) MarkNotificationRead(ctx context.Context, ownerType string, ownerID int64, id string) error {
	return s.handler.svc.MarkUserNotificationRead(ctx, ownerID, id)
}

func (s userNotificationWSStore) MarkAllNotificationsRead(ctx context.Context, ownerType string, ownerID int64) error {
	return s.handler.svc.MarkAllUserNotificationsRead(ctx, ownerID)
}

func (h *Handler) webMarkNotificationRead(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiMarkNotificationRead(w, r)
		return
	}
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
	if wantsFrontendJSON(r) {
		h.apiMarkAllNotificationsRead(w, r)
		return
	}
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
	if wantsFrontendJSON(r) {
		h.apiClearNotifications(w, r)
		return
	}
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

func (h *Handler) webConfirmClearNotifications(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.webUser(w, r); !ok {
		return
	}
	p := h.page(w, r, "Notifications", nil)
	p.NotificationCenter = h.userNotificationCenter(p.Language, p.CSRF, nil, 0)
	p.NotificationCenter.ConfirmClear = true
	if err := h.templates.Render(w, http.StatusOK, "notifications", p); err != nil {
		h.renderErr(w, r, "message", "Notifications", messageData{}, err)
		return
	}
}

func (h *Handler) userNotificationCenter(lang, csrf string, items []model.Notification, unread int) template.NotificationCenter {
	center := template.NotificationCenter{
		Enabled: true, UnreadCount: unread, ListURL: "/users/notifications",
		ReadAllURL: "/users/notifications/read-all", ClearURL: "/users/notifications/clear",
		WSURL: "/users/notifications/ws", CSRF: csrf,
		Items: make([]template.NotificationItem, 0, len(items)),
	}
	for _, item := range items {
		link := item.Link
		if !store.ValidNotificationLink(link) {
			link = ""
		}
		readURL := ""
		if item.Unread() {
			readURL = "/users/notifications/" + item.ID + "/read"
		}
		center.Items = append(center.Items, template.NotificationItem{
			ID: item.ID, Type: item.Level, Title: item.Title, Message: item.Body,
			Link: link, Read: !item.Unread(), CreatedAtISO: item.CreatedAt.Format(time.RFC3339),
			CreatedAtText: template.RelativeTime(lang, item.CreatedAt),
			MarkReadURL:   readURL,
		})
	}
	return center
}

type userNotificationPreferenceRow struct {
	Event    string
	Label    string
	WebUI    bool
	Required bool
	HasEmail bool
	Email    bool
}

type userNotificationPreferencesPage struct {
	Rows       []userNotificationPreferenceRow
	EmailReady bool
}

func (h *Handler) webUserNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiUserNotificationPreferences(w, r)
		return
	}
	caller, ok := h.webUser(w, r)
	if !ok {
		return
	}
	prefs, err := h.svc.UserNotificationPreferences(r.Context(), caller.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Notification preferences", nil, err)
		return
	}
	emailReady := h.config.SMTPAvailable()
	data := userNotificationPreferencesPage{EmailReady: emailReady}
	page := h.page(w, r, "Notification preferences", data)
	data.Rows = userNotificationPreferenceRows(page.Language, prefs, emailReady)
	page.Data = data
	if err := h.templates.Render(w, http.StatusOK, "notificationsettings", page); err != nil {
		h.renderErr(w, r, "message", "Notification preferences", nil, err)
	}
}

func (h *Handler) webSaveUserNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		request := r.Clone(r.Context())
		request.Method = http.MethodPatch
		h.apiUserNotificationPreferences(w, request)
		return
	}
	caller, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	for key, values := range r.PostForm {
		if key == "csrf_token" {
			continue
		}
		switch key {
		case "webui.api_token_created", "webui.api_token_revoked", "webui.profile_updated":
			if len(values) != 1 || values[0] != "true" {
				http.Error(w, http.StatusText(http.StatusUnprocessableEntity), http.StatusUnprocessableEntity)
				return
			}
		case "webui.password_changed", "webui.two_factor_changed", "webui.login_alert", "webui.recovery_key_used", "webui.recovery_keys_low":
			http.Error(w, http.StatusText(http.StatusUnprocessableEntity), http.StatusUnprocessableEntity)
			return
		default:
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
	}
	prefs, err := h.svc.UserNotificationPreferences(r.Context(), caller.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Notification preferences", nil, err)
		return
	}
	for _, event := range []string{"api_token_created", "api_token_revoked", "profile_updated"} {
		prefs.WebUI[event] = formBool(r, "webui."+event)
	}
	if err := h.svc.SaveUserNotificationPreferences(r.Context(), caller.UserID, prefs); err != nil {
		h.renderErr(w, r, "notificationsettings", "Notification preferences", userNotificationPreferencesPage{
			Rows:       userNotificationPreferenceRows(h.page(w, r, "", nil).Language, prefs, h.config.SMTPAvailable()),
			EmailReady: h.config.SMTPAvailable(),
		}, err)
		return
	}
	redirect(w, r, "/users/settings/notifications")
}

type userNotificationPreferencesPatch struct {
	WebUI json.RawMessage `json:"webui"`
	Email json.RawMessage `json:"email"`
}

func (h *Handler) apiUserNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	prefs, err := h.svc.UserNotificationPreferences(r.Context(), caller.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}
	if r.Method == http.MethodGet {
		sendOK(w, prefs)
		return
	}
	var patch userNotificationPreferencesPatch
	if _, err := bind(r, &patch); err != nil {
		badRequest(w)
		return
	}
	if err := applyUserNotificationPreferencesPatch(&prefs, patch); err != nil {
		if errors.Is(err, errUnknownNotificationPreference) {
			badRequest(w)
			return
		}
		validation := apierror.New(apierror.CodeValidationFailed)
		validation.HTTPStatusCode = http.StatusUnprocessableEntity
		_ = apierror.SendError(w, validation)
		return
	}
	if err := h.svc.SaveUserNotificationPreferences(r.Context(), caller.UserID, prefs); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, prefs)
}

func userNotificationPreferenceRows(lang string, prefs model.UserNotificationPreferences, emailReady bool) []userNotificationPreferenceRow {
	events := []struct {
		name     string
		required bool
		email    bool
	}{
		{name: "password_changed", required: true, email: true},
		{name: "two_factor_changed", required: true, email: true},
		{name: "login_alert", required: true, email: true},
		{name: "recovery_key_used", required: true, email: true},
		{name: "recovery_keys_low", required: true, email: true},
		{name: "api_token_created"},
		{name: "api_token_revoked"},
		{name: "profile_updated"},
	}
	rows := make([]userNotificationPreferenceRow, 0, len(events))
	for _, event := range events {
		rows = append(rows, userNotificationPreferenceRow{
			Event: event.name, Label: i18n.Translate(lang, "notifications.events."+event.name),
			WebUI: prefs.WebUI[event.name], Required: event.required,
			HasEmail: emailReady && event.email, Email: prefs.Email[event.name],
		})
	}
	return rows
}

var errUnknownNotificationPreference = errors.New("handler: unknown notification preference")

func applyUserNotificationPreferencesPatch(prefs *model.UserNotificationPreferences, patch userNotificationPreferencesPatch) error {
	if len(patch.Email) != 0 {
		return errors.New("handler: user email preferences are immutable")
	}
	if len(patch.WebUI) == 0 {
		return nil
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(patch.WebUI, &values); err != nil || values == nil {
		return errors.New("handler: invalid WebUI notification preferences")
	}
	for event, raw := range values {
		switch event {
		case "api_token_created", "api_token_revoked", "profile_updated":
		case "password_changed", "two_factor_changed", "login_alert", "recovery_key_used", "recovery_keys_low":
			return errors.New("handler: required security notification choices cannot be changed")
		default:
			return errUnknownNotificationPreference
		}
		var enabled *bool
		if err := json.Unmarshal(raw, &enabled); err != nil || enabled == nil {
			return errors.New("handler: notification preference must be boolean")
		}
		prefs.WebUI[event] = *enabled
	}
	return nil
}
