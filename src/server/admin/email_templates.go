package admin

import (
	"context"
	"net/http"
	"net/mail"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/notify"
)

type emailTemplateRow struct {
	Name   string
	Custom bool
}
type emailTemplatePageData struct {
	Templates []emailTemplateRow
	Name      string
	Subject   string
	Body      string
	Variables []string
	Errors    []string
	Warnings  []string
	Preview   *notify.Template
	Recipient string
}

func (h *Handler) templateConfigDir() string { return filepath.Dir(h.config.Path()) }

func (h *Handler) emailTemplatesPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	data := emailTemplatePageData{}
	for _, name := range notify.TemplateNames {
		data.Templates = append(data.Templates, emailTemplateRow{Name: name, Custom: notify.HasOverride(h.templateConfigDir(), name)})
	}
	sort.Slice(data.Templates, func(i, j int) bool { return data.Templates[i].Name < data.Templates[j].Name })
	p := h.page(w, r, h.translate(w, r, "admin_email.templates_title"), data)
	if err := h.templates.Render(w, http.StatusOK, "adminemailtemplates", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) editEmailTemplatePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	loaded, err := notify.Load(h.templateConfigDir(), name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data := emailTemplatePageData{Name: name, Subject: loaded.Subject, Body: loaded.Body, Variables: templateVariables(name)}
	if admin, ok := h.currentAdmin(r); ok {
		data.Recipient = admin.Email
	}
	if err := h.renderEmailTemplate(w, r, http.StatusOK, data); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) saveEmailTemplate(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderEmailTemplateError(w, r, http.StatusBadRequest, emailTemplatePageData{}, "admin_panel.form_error")
		return
	}
	data := emailTemplateForm(r)
	template := notify.Template{Subject: data.Subject, Body: data.Body}
	validation := notify.Validate(data.Name, template)
	if !validation.OK() {
		data.Errors = h.localizeTemplateFindings(w, r, validation.Errors)
		data.Warnings = h.localizeTemplateFindings(w, r, validation.Warnings)
		h.renderEmailTemplateError(w, r, http.StatusBadRequest, data, "")
		return
	}
	if err := notify.SaveOverride(h.templateConfigDir(), data.Name, template); err != nil {
		h.renderEmailTemplateError(w, r, http.StatusInternalServerError, data, "admin_email.template_save_error")
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/email/templates/"+url.PathEscape(data.Name)+"?result=saved")
}

func (h *Handler) previewEmailTemplate(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderEmailTemplateError(w, r, http.StatusBadRequest, emailTemplatePageData{}, "admin_panel.form_error")
		return
	}
	data := emailTemplateForm(r)
	original := notify.Template{Subject: data.Subject, Body: data.Body}
	validation := notify.Validate(data.Name, original)
	data.Errors = h.localizeTemplateFindings(w, r, validation.Errors)
	data.Warnings = h.localizeTemplateFindings(w, r, validation.Warnings)
	if validation.OK() {
		rendered := notify.RenderTemplate(original, h.templateSampleValues(w, r))
		data.Preview = &rendered
	}
	h.renderEmailTemplateError(w, r, http.StatusOK, data, "")
}

func (h *Handler) resetEmailTemplate(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderEmailTemplateError(w, r, http.StatusBadRequest, emailTemplatePageData{}, "admin_panel.form_error")
		return
	}
	name := r.PathValue("name")
	if strings.TrimSpace(formValue(r, "confirm")) != name {
		h.renderEmailTemplateError(w, r, http.StatusBadRequest, emailTemplatePageData{Name: name}, "admin_email.reset_confirm")
		return
	}
	if err := notify.ResetOverride(h.templateConfigDir(), name); err != nil {
		http.NotFound(w, r)
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/email/templates/"+url.PathEscape(name)+"?result=reset")
}

func (h *Handler) sendTemplateTest(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderEmailTemplateError(w, r, http.StatusBadRequest, emailTemplatePageData{}, "admin_panel.form_error")
		return
	}
	data := emailTemplateForm(r)
	name := data.Name
	recipientText := data.Recipient
	if recipientText == "" {
		recipientText = admin.Email
	}
	recipient, err := mail.ParseAddress(recipientText)
	if err != nil {
		data := emailTemplateForm(r)
		data.Errors = []string{h.translate(w, r, "admin_email.test_recipient_error")}
		h.renderEmailTemplateError(w, r, http.StatusBadRequest, data, "")
		return
	}
	template := notify.Template{Subject: data.Subject, Body: data.Body}
	if strings.TrimSpace(template.Subject) == "" || strings.TrimSpace(template.Body) == "" {
		var err error
		template, err = notify.Load(h.templateConfigDir(), name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}
	validation := notify.Validate(name, template)
	if !validation.OK() {
		data.Errors = h.localizeTemplateFindings(w, r, validation.Errors)
		h.renderEmailTemplateError(w, r, http.StatusBadRequest, data, "")
		return
	}
	settings := h.config.Server.Notifications.Email
	fromName, fromAddressValue := h.senderDefaults()
	if settings.From.Name != "" {
		fromName = settings.From.Name
	}
	if settings.From.Email != "" {
		fromAddressValue = settings.From.Email
	}
	fromEmail, err := mail.ParseAddress(fromAddressValue)
	if err != nil {
		data := emailTemplateForm(r)
		data.Errors = []string{h.translate(w, r, "admin_email.from_email_required")}
		h.renderEmailTemplateError(w, r, http.StatusBadRequest, data, "")
		return
	}
	rendered := notify.RenderTemplate(template, h.templateSampleValues(w, r))
	rendered.Subject = "[TEST] " + rendered.Subject
	from := (&mail.Address{Name: fromName, Address: fromEmail.Address}).String()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	smtp, available := h.config.SMTPTransport()
	if !available {
		data.Errors = []string{h.translate(w, r, "admin_email.template_test_error")}
		h.renderEmailTemplateError(w, r, http.StatusBadGateway, data, "")
		return
	}
	err = notify.Send(ctx, notify.SMTPConfig{Host: smtp.Host, Port: smtp.Port, Username: smtp.Username, Password: smtp.Password, TLS: smtp.TLS}, from, recipient.Address, rendered.Subject, rendered.Body)
	if err != nil {
		if h.audit != nil {
			h.audit("email.template_test", admin.Username, map[string]any{"template": name, "recipient": recipient.Address, "subject": rendered.Subject}, false)
		}
		data.Errors = []string{h.translate(w, r, "admin_email.template_test_error")}
		h.renderEmailTemplateError(w, r, http.StatusBadGateway, data, "")
		return
	}
	if h.audit != nil {
		h.audit("email.template_test", admin.Username, map[string]any{"template": name, "recipient": recipient.Address, "subject": rendered.Subject}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/email/templates/"+url.PathEscape(name)+"?result=tested")
}

func (h *Handler) renderEmailTemplate(w http.ResponseWriter, r *http.Request, status int, data emailTemplatePageData) error {
	p := h.page(w, r, h.translate(w, r, "admin_email.template_title"), data)
	switch r.URL.Query().Get("result") {
	case "saved":
		p.Notice = h.translate(w, r, "admin_email.template_saved")
	case "reset":
		p.Notice = h.translate(w, r, "admin_email.template_reset")
	case "tested":
		p.Notice = h.translate(w, r, "admin_email.template_test_sent")
	}
	return h.templates.Render(w, status, "adminemailtemplate", p)
}

func (h *Handler) renderEmailTemplateError(w http.ResponseWriter, r *http.Request, status int, data emailTemplatePageData, key string) {
	if key != "" {
		data.Errors = append(data.Errors, h.translate(w, r, key))
	}
	if len(data.Variables) == 0 {
		data.Variables = templateVariables(data.Name)
	}
	if err := h.renderEmailTemplate(w, r, status, data); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func emailTemplateForm(r *http.Request) emailTemplatePageData {
	name := r.PathValue("name")
	return emailTemplatePageData{Name: name, Subject: formValue(r, "subject"), Body: formValue(r, "body"), Variables: templateVariables(name), Recipient: strings.TrimSpace(formValue(r, "to"))}
}

func templateVariables(name string) []string {
	vars := append([]string(nil), notify.GlobalVariables...)
	vars = append(vars, notify.TemplateVariables[name]...)
	sort.Strings(vars)
	return vars
}

func (h *Handler) localizeTemplateFindings(w http.ResponseWriter, r *http.Request, findings []string) []string {
	localized := make([]string, 0, len(findings))
	for _, finding := range findings {
		switch finding {
		case "Subject cannot be empty":
			localized = append(localized, h.translate(w, r, "admin_email.subject_empty"))
		case "Body cannot be empty":
			localized = append(localized, h.translate(w, r, "admin_email.body_empty"))
		case "Account emails must include {recipient_email}":
			localized = append(localized, h.translate(w, r, "admin_email.recipient_required"))
		case "Subject line is longer than 78 characters":
			localized = append(localized, h.translate(w, r, "admin_email.subject_long_warning"))
		case "Account emails should include a disclaimer for unsolicited recipients":
			localized = append(localized, h.translate(w, r, "admin_email.disclaimer_warning"))
		default:
			if strings.HasPrefix(finding, "Invalid template syntax at line ") {
				line := strings.TrimPrefix(finding, "Invalid template syntax at line ")
				localized = append(localized, strings.ReplaceAll(h.translate(w, r, "admin_email.invalid_syntax"), "{line}", line))
				continue
			}
			if strings.HasPrefix(finding, "Unknown variable: {") {
				message := strings.TrimPrefix(finding, "Unknown variable: {")
				message = strings.TrimSuffix(message, "}")
				if strings.Contains(message, "}. Did you mean {") {
					parts := strings.SplitN(message, "}. Did you mean {", 2)
					name := strings.TrimSuffix(parts[0], "}")
					suggested := strings.TrimSuffix(parts[1], "}?")
					localized = append(localized, strings.NewReplacer("{variable}", name, "{suggestion}", suggested).Replace(h.translate(w, r, "admin_email.unknown_variable_suggestion")))
				} else {
					localized = append(localized, strings.ReplaceAll(h.translate(w, r, "admin_email.unknown_variable"), "{variable}", message))
				}
			} else {
				localized = append(localized, finding)
			}
		}
	}
	return localized
}

func (h *Handler) templateSampleValues(w http.ResponseWriter, r *http.Request) map[string]string {
	protocol := "http"
	if h.isHTTPS != nil && h.isHTTPS(r) {
		protocol = "https"
	}
	host := r.Host
	if h.fqdn != nil {
		if configured := strings.TrimSpace(h.fqdn()); configured != "" {
			host = configured
		}
	}
	origin := protocol + "://" + host
	admin, _ := h.currentAdmin(r)
	now := time.Now().UTC()
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	timestamp := commonformat.FormatTimeWithPreferences(now, lang, zone, dateFormat, timeFormat)
	year := commonformat.YearInLanguage(now.In(zone).Year(), lang)
	values := map[string]string{"app_name": h.config.Server.ApplicationName, "app_url": origin + h.config.Server.BaseURL, "fqdn": host, "onion_url": "https://sample.onion", "onion_address": "sample.onion", "i2p_url": "http://sample.b32.i2p", "i2p_address": "sample.b32.i2p", "admin_email": admin.Email, "recipient_email": "user@example.com", "recipient_username": "sampleuser", "timestamp": timestamp, "year": year, "admin_url": origin + h.config.AdminBasePath(), "login_url": origin + "/server/auth/login", "profile_url": origin + "/users/settings", "reset_link": origin + "/server/auth/reset/sample-token", "verify_link": origin + "/server/auth/verify/sample-token", "expires": "24 hours", "ip": "192.168.1.100", "location": "Sample location", "device": "Sample device", "time": timestamp, "event": "Sample security event", "details": "Sample details", "setup_url": origin + "/users/settings/mfa", "dismiss_url": origin + "/users/settings", "method": "TOTP", "token_name": "sample token", "filename": "backup.tar.gz", "size": "1 MB", "expires_in": "14 days", "expiry_date": "2030-01-01", "valid_until": "2030-01-01", "next_retry": "in one hour", "task_name": "database_check", "error": "Sample error", "next_run": "in one hour", "version": "1.0.0", "mode": "production", "reason": "planned maintenance", "uptime": "1 day", "current_version": "1.0.0", "new_version": "1.0.1", "channel": "stable", "previous_version": "1.0.0", "breach_id": "sample", "breach_date": "2030-01-01", "breach_type": "sample", "affected_data": "sample data", "breach_summary": "Sample summary", "recommended_actions": "Review account security", "contact_email": admin.Email, "contact_phone": "+1 555 0100", "dpo_contact": admin.Email, "regulatory_notice": "Sample notice", "notification_deadline": "30 days", "severity": "medium", "detection_method": "Sample method", "trigger": "Sample trigger", "source_ip": "192.168.1.100", "affected_scope": "Sample scope", "affected_users": "1", "auto_actions": "None", "compliance_requirements": "Sample requirements", "notify_deadline": "30 days"}
	return values
}
