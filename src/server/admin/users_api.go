package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/notify"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/service"
)

type createUserActivationInput struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Role     string `json:"role"`
}

type createUserActivationResponse struct {
	ID            int64   `json:"id"`
	Username      string  `json:"username"`
	Email         string  `json:"email"`
	Status        string  `json:"status"`
	ActivationURL *string `json:"activation_url"`
	Delivery      string  `json:"delivery"`
}

type regularUserListItem struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
	Role     string `json:"role"`
	Status   string `json:"status"`
}

func (h *Handler) apiListRegularUsers(w http.ResponseWriter, r *http.Request) {
	operatorHash := security.HashToken(h.config.Server.Token)
	_, ok := h.authorizeAdminAPI(w, r, operatorHash)
	if !ok {
		return
	}
	if h.regularUsers == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	limit, offset := 50, 0
	var err error
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
	}
	if limit > 200 {
		limit = 200
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		offset, err = strconv.Atoi(raw)
		if err != nil || offset < 0 {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
	}
	accounts, err := h.regularUsers.Store().ListUsers(r.Context(), limit, offset)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	total, err := h.regularUsers.Store().CountUsers(r.Context())
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	result := make([]regularUserListItem, 0, len(accounts))
	for _, account := range accounts {
		status := account.AccountStatus
		if status == "" || status == "active" {
			status = account.Status
		}
		result = append(result, regularUserListItem{
			ID: account.ID, Username: account.Username, Email: maskActivationEmail(account.Email), Role: account.Role, Status: status,
		})
	}
	_ = apierror.SendOK(w, map[string]any{"users": result, "total": total, "limit": limit, "offset": offset})
}

func (h *Handler) apiCreateUserForActivation(w http.ResponseWriter, r *http.Request) {
	operatorHash := security.HashToken(h.config.Server.Token)
	auth, ok := h.authorizeAdminAPI(w, r, operatorHash)
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	if h.regularUsers == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	var input createUserActivationInput
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	origin, ok := h.activationOrigin()
	if !ok {
		_ = apierror.SendErrorCode(w, apierror.CodePublicOriginRequired)
		return
	}
	issued, err := h.regularUsers.CreateUserForAdminActivation(r.Context(), input.Username, input.Email, input.Role)
	if err != nil {
		if errors.Is(err, service.ErrConflict) {
			_ = apierror.SendErrorCode(w, apierror.CodeConflict)
			return
		}
		code := apierror.CodeServerError
		switch {
		case errors.Is(err, service.ErrValidation):
			code = apierror.CodeValidationFailed
		case errors.Is(err, service.ErrDisabled):
			code = apierror.CodeForbidden
		}
		_ = apierror.SendError(w, apierror.Wrap(code, err))
		return
	}
	baseURL := strings.TrimSuffix(h.config.Server.BaseURL, "/")
	activationURL := origin + baseURL + "/server/auth/activate/" + url.PathEscape(issued.Token)
	responseURL := &activationURL
	delivery := "unavailable"
	if h.sendActivationEmail(r.Context(), issued.User.Email, issued.User.Username, activationURL, origin) {
		responseURL = nil
		delivery = "sent"
	}
	if h.audit != nil {
		h.audit("user.activation_created", auth.actor, map[string]any{"user_id": issued.User.ID, "username": issued.User.Username, "delivery": delivery}, true)
	}
	w.WriteHeader(http.StatusCreated)
	_ = apierror.WriteJSON(w, apierror.Response{OK: true, Data: createUserActivationResponse{
		ID: issued.User.ID, Username: issued.User.Username, Email: maskActivationEmail(issued.User.Email),
		Status: "pending_activation", ActivationURL: responseURL, Delivery: delivery,
	}})
}

func (h *Handler) activationOrigin() (string, bool) {
	if value := strings.TrimSpace(h.config.Server.PublicOrigin); value != "" {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", false
		}
		return strings.TrimSuffix(value, "/"), true
	}
	if h.publicURLs == nil {
		return "", false
	}
	startupURL, ok := h.publicURLs.BuildStartupURL("")
	if !ok {
		return "", false
	}
	parsed, err := url.Parse(startupURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", false
	}
	return parsed.Scheme + "://" + parsed.Host, true
}

func (h *Handler) sendActivationEmail(ctx context.Context, recipient, username, activationURL, origin string) bool {
	settings := h.config.Server.Notifications.Email
	smtp, available := h.config.SMTPTransport()
	if !available {
		return false
	}
	fromEmail := strings.TrimSpace(settings.From.Email)
	if fromEmail == "" {
		parsedOrigin, err := url.Parse(origin)
		if err != nil || parsedOrigin.Hostname() == "" {
			return false
		}
		fromEmail = "no-reply@" + parsedOrigin.Hostname()
	}
	fromName := strings.TrimSpace(settings.From.Name)
	if fromName == "" {
		fromName = h.config.Server.ApplicationName
	}
	from, err := mail.ParseAddress((&mail.Address{Name: fromName, Address: fromEmail}).String())
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	body := "Hello " + username + ",\n\nComplete your account setup within 24 hours by visiting:\n" + activationURL + "\n"
	return notify.Send(ctx, notify.SMTPConfig{
		Host: smtp.Host, Port: smtp.Port, Username: smtp.Username,
		Password: smtp.Password, TLS: smtp.TLS,
	}, from.String(), recipient, "Activate your account", body) == nil
}

func maskActivationEmail(email string) string {
	address, err := mail.ParseAddress(email)
	if err != nil {
		return ""
	}
	local, domain, ok := strings.Cut(address.Address, "@")
	if !ok {
		return ""
	}
	return local[:1] + strings.Repeat("*", min(len(local)-1, 8)) + "@" + domain
}
