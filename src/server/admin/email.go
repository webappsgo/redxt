package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/notify"
)

type emailSettingsData struct {
	Host               string
	Port               int
	Username           string
	PasswordConfigured bool
	TLS                string
	FromName           string
	FromEmail          string
}

func (h *Handler) emailSettings() emailSettingsData {
	settings := h.config.Server.Notifications.Email
	fromName, fromEmail := h.senderDefaults()
	if settings.From.Name != "" {
		fromName = settings.From.Name
	}
	if settings.From.Email != "" {
		fromEmail = settings.From.Email
	}
	return emailSettingsData{
		Host:               settings.SMTP.Host,
		Port:               settings.SMTP.Port,
		Username:           settings.SMTP.Username,
		PasswordConfigured: settings.SMTP.Password != "",
		TLS:                settings.SMTP.TLS,
		FromName:           fromName,
		FromEmail:          fromEmail,
	}
}

func (h *Handler) senderDefaults() (string, string) {
	name := h.config.Server.ApplicationName
	fqdn := ""
	if h.fqdn != nil {
		fqdn = strings.TrimSpace(h.fqdn())
	}
	if fqdn == "" {
		return name, ""
	}
	return name, "no-reply@" + fqdn
}

func (h *Handler) emailPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	p := h.page(w, r, h.translate(w, r, "admin_email.title"), h.emailSettings())
	switch r.URL.Query().Get("result") {
	case "saved":
		p.Notice = h.translate(w, r, "admin_email.saved")
	case "sent":
		p.Notice = h.translate(w, r, "admin_email.test_sent")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminemail", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) saveEmailSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderEmailError(w, r, http.StatusBadRequest, "admin_panel.form_error")
		return
	}
	port, err := strconv.Atoi(strings.TrimSpace(formValue(r, "port")))
	host := strings.TrimSpace(formValue(r, "host"))
	username := strings.TrimSpace(formValue(r, "username"))
	tlsMode := strings.ToLower(strings.TrimSpace(formValue(r, "tls")))
	fromName := strings.TrimSpace(formValue(r, "from_name"))
	fromEmail := strings.TrimSpace(formValue(r, "from_email"))
	password := formValue(r, "password")
	if err != nil || port < 1 || port > 65535 || len(host) > 253 || strings.ContainsAny(host, "\x00\r\n") || len(username) > 255 || len(password) > 4096 || len([]rune(fromName)) > 120 || strings.ContainsAny(fromName, "\r\n") || (tlsMode != "auto" && tlsMode != "starttls" && tlsMode != "tls" && tlsMode != "none") {
		h.renderEmailError(w, r, http.StatusBadRequest, "admin_email.validation_error")
		return
	}
	if fromEmail != "" {
		parsed, e := mail.ParseAddress(fromEmail)
		if e != nil || parsed.Address != fromEmail {
			h.renderEmailError(w, r, http.StatusBadRequest, "admin_email.validation_error")
			return
		}
	}
	previous := h.config.Server.Notifications.Email
	updated := previous
	updated.SMTP.Host = host
	updated.SMTP.Port = port
	updated.SMTP.Username = username
	updated.SMTP.TLS = tlsMode
	if formValue(r, "clear_password") == "1" {
		updated.SMTP.Password = ""
	} else if password != "" {
		updated.SMTP.Password = password
	}
	updated.From.Name = fromName
	updated.From.Email = fromEmail
	h.config.Server.Notifications.Email = updated
	if err := h.config.Save(); err != nil {
		h.config.Server.Notifications.Email = previous
		h.renderEmailError(w, r, http.StatusInternalServerError, "admin_email.save_error")
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/email?result=saved")
}

func (h *Handler) sendTestEmail(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderEmailError(w, r, http.StatusBadRequest, "admin_panel.form_error")
		return
	}
	settings := h.config.Server.Notifications.Email
	recipient, err := mail.ParseAddress(admin.Email)
	if err != nil {
		h.renderEmailError(w, r, http.StatusBadRequest, "admin_email.test_recipient_error")
		return
	}
	fromName, fromEmail := h.senderDefaults()
	if settings.From.Name != "" {
		fromName = settings.From.Name
	}
	if settings.From.Email != "" {
		fromEmail = settings.From.Email
	}
	fromAddress, err := mail.ParseAddress(fromEmail)
	if err != nil {
		h.renderEmailError(w, r, http.StatusBadRequest, "admin_email.from_email_required")
		return
	}
	from := (&mail.Address{Name: fromName, Address: fromAddress.Address}).String()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	message := fmt.Sprintf("This is a test email from %s.\n", h.config.Server.ApplicationName)
	err = notify.Send(ctx, notify.SMTPConfig{Host: settings.SMTP.Host, Port: settings.SMTP.Port, Username: settings.SMTP.Username, Password: settings.SMTP.Password, TLS: settings.SMTP.TLS}, from, recipient.Address, "Email configuration test", message)
	if err != nil {
		h.renderEmailError(w, r, http.StatusBadGateway, "admin_email.test_error")
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/email?result=sent")
}

func (h *Handler) renderEmailError(w http.ResponseWriter, r *http.Request, status int, key string) {
	h.renderErr(w, r, status, "adminemail", h.translate(w, r, "admin_email.title"), h.emailSettings(), h.translate(w, r, key))
}
