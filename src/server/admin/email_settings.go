package admin

import (
	"context"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/notify"
)

type emailSettingsPageData struct {
	Host               string
	Port               int
	Username           string
	TLS                string
	FromName           string
	FromEmail          string
	PasswordConfigured bool
}

func (h *Handler) senderDefaults() (string, string) {
	name := strings.TrimSpace(h.config.Server.ApplicationName)
	if name == "" {
		name = "redxt"
	}
	fqdn := ""
	if h.fqdn != nil {
		fqdn = strings.TrimSpace(h.fqdn())
	}
	if fqdn == "" {
		fqdn = strings.TrimSpace(h.config.Server.FQDN)
	}
	if fqdn == "" {
		return name, ""
	}
	return name, "no-reply@" + fqdn
}

func (h *Handler) emailSettingsData() emailSettingsPageData {
	email := h.config.Server.Notifications.Email
	name, from := h.senderDefaults()
	if email.From.Name != "" {
		name = email.From.Name
	}
	if email.From.Email != "" {
		from = email.From.Email
	}
	return emailSettingsPageData{
		Host: email.SMTP.Host, Port: email.SMTP.Port, Username: email.SMTP.Username,
		TLS: email.SMTP.TLS, FromName: name, FromEmail: from,
		PasswordConfigured: email.SMTP.Password != "",
	}
}

func (h *Handler) emailPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	p := h.page(w, r, h.translate(w, r, "admin_email.title"), h.emailSettingsData())
	if r.URL.Query().Get("result") == "saved" {
		p.Notice = h.translate(w, r, "admin_email.saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminemail", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) saveEmailSettings(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderEmailSettingsError(w, r, http.StatusBadRequest, "admin_panel.form_error")
		return
	}
	port, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("port")))
	tls := strings.ToLower(strings.TrimSpace(r.PostFormValue("tls")))
	host := strings.TrimSpace(r.PostFormValue("host"))
	username := strings.TrimSpace(r.PostFormValue("username"))
	fromName := strings.TrimSpace(r.PostFormValue("from_name"))
	fromEmail := strings.TrimSpace(r.PostFormValue("from_email"))
	if err != nil || port < 1 || port > 65535 || !containsString(config.SMTPTLSModes, tls) ||
		len(host) > 253 || strings.ContainsAny(host, " \t\r\n") || len(username) > 255 || len(fromName) > 120 ||
		(fromEmail != "" && validMailAddress(fromEmail) != nil) {
		h.renderEmailSettingsError(w, r, http.StatusBadRequest, "admin_email.validation_error")
		return
	}
	previous := h.config.Server.Notifications.Email
	updated := previous
	updated.SMTP.Host, updated.SMTP.Port, updated.SMTP.Username, updated.SMTP.TLS = host, port, username, tls
	if strings.TrimSpace(r.PostFormValue("password")) != "" {
		updated.SMTP.Password = r.PostFormValue("password")
	}
	if r.PostFormValue("clear_password") == "1" {
		updated.SMTP.Password = ""
	}
	updated.From.Name, updated.From.Email = fromName, fromEmail
	h.config.Server.Notifications.Email = updated
	if err := h.config.Save(); err != nil {
		h.config.Server.Notifications.Email = previous
		h.renderEmailSettingsError(w, r, http.StatusInternalServerError, "admin_email.save_error")
		return
	}
	if host == "" {
		h.config.SetSMTPRuntime("", 0, false)
	} else {
		h.config.SetSMTPRuntime(host, port, notify.TestConnection(host, port, 2*time.Second) == nil)
	}
	if h.audit != nil {
		h.audit("email.settings_updated", admin.Username, map[string]any{
			"smtp_host_configured": host != "", "smtp_auth_configured": username != "",
			"sender_configured": fromEmail != "",
		}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/email?result=saved")
}

func (h *Handler) sendTestEmail(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderEmailSettingsError(w, r, http.StatusBadRequest, "admin_panel.form_error")
		return
	}
	recipient := admin.NotificationEmail
	if recipient == "" {
		recipient = admin.Email
	}
	parsedRecipient, err := mail.ParseAddress(recipient)
	if err != nil || parsedRecipient.Address != recipient {
		h.renderEmailSettingsError(w, r, http.StatusBadRequest, "admin_email.test_recipient_error")
		return
	}
	settings := h.config.Server.Notifications.Email
	smtp, available := h.config.SMTPTransport()
	if !available {
		h.renderEmailSettingsError(w, r, http.StatusBadGateway, "admin_email.test_error")
		return
	}
	fromName, fromValue := h.senderDefaults()
	if settings.From.Name != "" {
		fromName = settings.From.Name
	}
	if settings.From.Email != "" {
		fromValue = settings.From.Email
	}
	fromAddress, err := mail.ParseAddress(fromValue)
	if err != nil || fromAddress.Address != fromValue {
		h.renderEmailSettingsError(w, r, http.StatusBadRequest, "admin_email.from_email_required")
		return
	}
	appName := strings.TrimSpace(h.config.Server.ApplicationName)
	fqdn := strings.TrimSpace(h.config.Server.FQDN)
	body := "This test message was requested from the redxt admin email settings.\n\nThis email was sent to: " + recipient + "\nFrom: " + appName
	if fqdn != "" {
		body += " (" + fqdn + ")"
	}
	body += "\n\nIf you did not request this test, you can ignore this message.\n"
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	from := (&mail.Address{Name: fromName, Address: fromAddress.Address}).String()
	if err := notify.Send(ctx, notify.SMTPConfig{
		Host: smtp.Host, Port: smtp.Port, Username: smtp.Username,
		Password: smtp.Password, TLS: smtp.TLS,
	}, from, recipient, "[TEST] "+appName+" email delivery", body); err != nil {
		h.renderEmailSettingsError(w, r, http.StatusBadGateway, "admin_email.test_error")
		return
	}
	if h.audit != nil {
		h.audit("email.test_sent", admin.Username, map[string]any{"recipient": recipient}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/email?result=tested")
}

func validMailAddress(value string) error {
	parsed, err := mail.ParseAddress(value)
	if err != nil || parsed.Address != value {
		return http.ErrNotSupported
	}
	return nil
}

func (h *Handler) renderEmailSettingsError(w http.ResponseWriter, r *http.Request, status int, key string) {
	p := h.page(w, r, h.translate(w, r, "admin_email.title"), h.emailSettingsData())
	p.Error = h.translate(w, r, key)
	if err := h.templates.Render(w, status, "adminemail", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}
