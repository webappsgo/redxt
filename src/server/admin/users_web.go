package admin

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/service"
)

type regularUsersPageData struct {
	Users         []regularUserListItem
	Total         int
	TotalDisplay  string
	Limit         int
	Offset        int
	Previous      int
	Next          int
	HasPrevious   bool
	HasNext       bool
	ActivationURL string
	Delivery      string
	ErrorKey      string
}

func (h *Handler) regularUsersPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	data, err := h.regularUsersPageData(w, r)
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	h.render(w, r, http.StatusOK, "adminusers", h.translate(w, r, "admin_users.title"), data)
}

func (h *Handler) createRegularUserPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderRegularUsersError(w, r, http.StatusBadRequest, "admin_users.errors.invalid_form", regularUsersPageData{})
		return
	}
	origin, ok := h.activationOrigin()
	if !ok {
		h.renderRegularUsersError(w, r, http.StatusServiceUnavailable, "admin_users.errors.public_origin_required", regularUsersPageData{})
		return
	}
	issued, err := h.regularUsers.CreateUserForAdminActivation(r.Context(), formValue(r, "username"), formValue(r, "email"), formValue(r, "role"))
	if err != nil {
		status, message := http.StatusInternalServerError, "admin_users.errors.create_failed"
		switch {
		case errors.Is(err, service.ErrConflict):
			status, message = http.StatusConflict, "admin_users.errors.duplicate"
		case errors.Is(err, service.ErrValidation):
			status, message = http.StatusUnprocessableEntity, "admin_users.errors.invalid_account"
		case errors.Is(err, service.ErrDisabled):
			status, message = http.StatusForbidden, "admin_users.errors.creation_disabled"
		}
		h.renderRegularUsersError(w, r, status, message, regularUsersPageData{})
		return
	}
	baseURL := strings.TrimSuffix(h.config.Server.BaseURL, "/")
	activationURL := origin + baseURL + "/server/auth/activate/" + url.PathEscape(issued.Token)
	delivery := "unavailable"
	if h.sendActivationEmail(r.Context(), issued.User.Email, issued.User.Username, activationURL, origin) {
		activationURL = ""
		delivery = "sent"
	}
	if h.audit != nil {
		h.audit("user.activation_created", admin.Username, map[string]any{"user_id": issued.User.ID, "username": issued.User.Username, "delivery": delivery}, true)
	}
	data, err := h.regularUsersPageData(w, r)
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	data.ActivationURL = activationURL
	data.Delivery = delivery
	w.Header().Set("Cache-Control", "no-store")
	h.render(w, r, http.StatusCreated, "adminusers", h.translate(w, r, "admin_users.title"), data)
}

func (h *Handler) regularUsersPageData(w http.ResponseWriter, r *http.Request) (regularUsersPageData, error) {
	limit, offset := 50, 0
	if value, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && r.URL.Query().Get("limit") != "" && value > 0 {
		limit = min(value, 200)
	}
	if value, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && r.URL.Query().Get("offset") != "" && value >= 0 {
		offset = value
	}
	accounts, err := h.regularUsers.Store().ListUsers(r.Context(), limit, offset)
	if err != nil {
		return regularUsersPageData{}, err
	}
	total, err := h.regularUsers.Store().CountUsers(r.Context())
	if err != nil {
		return regularUsersPageData{}, err
	}
	data := regularUsersPageData{
		Users: make([]regularUserListItem, 0, len(accounts)), Total: total,
		TotalDisplay: commonformat.CountInLanguage(int64(total), requestLanguage(h.config, w, r)), Limit: limit, Offset: offset,
	}
	data.HasPrevious = offset > 0
	data.Previous = max(0, offset-limit)
	data.Next = offset + len(accounts)
	data.HasNext = data.Next < total
	for _, account := range accounts {
		status := account.AccountStatus
		if status == "" || status == "active" {
			status = account.Status
		}
		data.Users = append(data.Users, regularUserListItem{ID: account.ID, Username: account.Username, Email: maskActivationEmail(account.Email), Role: account.Role, Status: status})
	}
	return data, nil
}

func (h *Handler) renderRegularUsersError(w http.ResponseWriter, r *http.Request, status int, message string, data regularUsersPageData) {
	loaded, err := h.regularUsersPageData(w, r)
	if err == nil {
		data.Users, data.Total, data.TotalDisplay, data.Limit, data.Offset = loaded.Users, loaded.Total, loaded.TotalDisplay, loaded.Limit, loaded.Offset
	}
	data.ErrorKey = message
	h.render(w, r, status, "adminusers", h.translate(w, r, "admin_users.title"), data)
}
