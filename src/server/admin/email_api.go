package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/notify"
	"github.com/webappsgo/redxt/src/user"
)

type apiEmailSettingsView struct {
	SMTP struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		TLS      string `json:"tls"`
	} `json:"smtp"`
	From struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"from"`
	Available          bool `json:"available"`
	PasswordConfigured bool `json:"password_configured"`
}

func (h *Handler) apiEmail(w http.ResponseWriter, r *http.Request, operatorTokenHash string) {
	auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = apierror.SendOK(w, h.apiEmailSettingsView())
	case http.MethodPatch:
		h.apiPatchEmail(w, r, auth)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiEmailSettingsView() apiEmailSettingsView {
	settings := h.config.Server.Notifications.Email
	var view apiEmailSettingsView
	_, available := h.config.SMTPTransport()
	view.SMTP.Host, view.SMTP.Port = settings.SMTP.Host, settings.SMTP.Port
	view.SMTP.Username, view.SMTP.TLS = settings.SMTP.Username, settings.SMTP.TLS
	view.From.Name, view.From.Email = settings.From.Name, settings.From.Email
	view.Available = available
	view.PasswordConfigured = settings.SMTP.Password != ""
	return view
}

func (h *Handler) apiPatchEmail(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var input struct {
		SMTP *struct {
			Host     *string         `json:"host"`
			Port     *int            `json:"port"`
			Username *string         `json:"username"`
			TLS      *string         `json:"tls"`
			Password json.RawMessage `json:"password"`
		} `json:"smtp"`
		From *struct {
			Name  *string `json:"name"`
			Email *string `json:"email"`
		} `json:"from"`
	}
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
	if input.SMTP == nil && input.From == nil {
		sendEmailValidationError(w)
		return
	}
	previous := h.config.Server.Notifications.Email
	candidate := previous
	if input.SMTP != nil {
		if input.SMTP.Host != nil {
			value := strings.TrimSpace(*input.SMTP.Host)
			if len(value) > 253 || strings.ContainsAny(value, " \t\r\n") {
				sendEmailValidationError(w)
				return
			}
			candidate.SMTP.Host = value
		}
		if input.SMTP.Port != nil {
			if *input.SMTP.Port < 1 || *input.SMTP.Port > 65535 {
				sendEmailValidationError(w)
				return
			}
			candidate.SMTP.Port = *input.SMTP.Port
		}
		if input.SMTP.Username != nil {
			if len(*input.SMTP.Username) > 255 {
				sendEmailValidationError(w)
				return
			}
			candidate.SMTP.Username = strings.TrimSpace(*input.SMTP.Username)
		}
		if input.SMTP.TLS != nil {
			value := strings.ToLower(strings.TrimSpace(*input.SMTP.TLS))
			if !containsString(config.SMTPTLSModes, value) {
				sendEmailValidationError(w)
				return
			}
			candidate.SMTP.TLS = value
		}
		if input.SMTP.Password != nil && string(input.SMTP.Password) != `""` {
			if string(input.SMTP.Password) == "null" {
				candidate.SMTP.Password = ""
			} else {
				var password string
				if err := json.Unmarshal(input.SMTP.Password, &password); err != nil {
					sendEmailValidationError(w)
					return
				}
				candidate.SMTP.Password = password
			}
		}
	}
	if input.From != nil {
		if input.From.Name != nil {
			if len(*input.From.Name) > 120 {
				sendEmailValidationError(w)
				return
			}
			candidate.From.Name = strings.TrimSpace(*input.From.Name)
		}
		if input.From.Email != nil {
			value := strings.TrimSpace(*input.From.Email)
			if value != "" {
				if _, err := user.ValidateEmail(value); err != nil {
					sendEmailValidationError(w)
					return
				}
			}
			candidate.From.Email = value
		}
	}
	h.config.Server.Notifications.Email = candidate
	if err := h.config.Save(); err != nil {
		h.config.Server.Notifications.Email = previous
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if input.SMTP != nil && (input.SMTP.Host != nil || input.SMTP.Port != nil) {
		if candidate.SMTP.Host == "" {
			h.config.SetSMTPRuntime("", 0, false)
		} else {
			h.config.SetSMTPRuntime(candidate.SMTP.Host, candidate.SMTP.Port,
				notify.TestConnection(candidate.SMTP.Host, candidate.SMTP.Port, 2*time.Second) == nil)
		}
	}
	h.auditAPI(r.Context(), "email.settings_updated", auth.actor, map[string]any{
		"smtp_host_configured": candidate.SMTP.Host != "", "smtp_auth_configured": candidate.SMTP.Username != "",
		"sender_configured": candidate.From.Email != "",
	}, true)
	_ = apierror.SendOK(w, h.apiEmailSettingsView())
}

func (h *Handler) apiEmailTest(w http.ResponseWriter, r *http.Request, operatorTokenHash string) {
	auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	var input struct {
		Recipient string `json:"recipient"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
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
	}
	admin := Admin{}
	var err error
	if !auth.operator {
		admin, err = h.svc.store.AdminByID(r.Context(), auth.adminID)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
	}
	recipient := strings.TrimSpace(input.Recipient)
	if recipient == "" {
		recipient = admin.NotificationEmail
		if recipient == "" {
			recipient = admin.Email
		}
	}
	parsed, err := mail.ParseAddress(recipient)
	if err != nil || parsed.Address != recipient {
		e := apierror.New(apierror.CodeRecipientRequired)
		e.HTTPStatusCode = http.StatusUnprocessableEntity
		_ = apierror.SendError(w, e)
		return
	}
	settings := h.config.Server.Notifications.Email
	smtp, available := h.config.SMTPTransport()
	if !available {
		sendEmailDeliveryError(w)
		return
	}
	fromName, fromValue := h.senderDefaults()
	if settings.From.Name != "" {
		fromName = settings.From.Name
	}
	if settings.From.Email != "" {
		fromValue = settings.From.Email
	}
	from, err := mail.ParseAddress(fromValue)
	if err != nil || from.Address != fromValue {
		sendEmailDeliveryError(w)
		return
	}
	body := "This test message was requested from the redxt admin email settings.\n\nThis email was sent to: " + recipient + "\nFrom: " + h.config.Server.ApplicationName
	if h.config.Server.FQDN != "" {
		body += " (" + h.config.Server.FQDN + ")"
	}
	body += "\n\nIf you did not request this test, you can ignore this message.\n"
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := notify.Send(ctx, notify.SMTPConfig{Host: smtp.Host, Port: smtp.Port,
		Username: smtp.Username, Password: smtp.Password, TLS: smtp.TLS},
		(&mail.Address{Name: fromName, Address: from.Address}).String(), recipient,
		"[TEST] "+h.config.Server.ApplicationName+" email delivery", body); err != nil {
		sendEmailDeliveryError(w)
		return
	}
	h.auditAPI(r.Context(), "email.test_sent", auth.actor, map[string]any{"recipient": maskActivationEmail(recipient)}, true)
	w.WriteHeader(http.StatusAccepted)
	_ = apierror.WriteJSON(w, apierror.Response{OK: true, Data: map[string]any{"queued": true, "recipient": maskActivationEmail(recipient)}})
}

func sendEmailValidationError(w http.ResponseWriter) {
	e := apierror.New(apierror.CodeValidationFailed)
	e.HTTPStatusCode = http.StatusUnprocessableEntity
	_ = apierror.SendError(w, e)
}

func sendEmailDeliveryError(w http.ResponseWriter) {
	e := apierror.New(apierror.CodeEmailDeliveryFailed)
	_ = apierror.SendError(w, e)
}
