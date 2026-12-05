package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/common/markdown"
	"github.com/webappsgo/redxt/src/config"
)

type privacySettingsData struct {
	Privacy   config.Privacy
	Sharing   string
	Services  string
	Extension string
}

func privacyTextRows(sharing []config.SharingCondition) string {
	rows := make([]string, 0, len(sharing))
	for _, item := range sharing {
		rows = append(rows, item.Condition+"|"+item.When+"|"+item.Data)
	}
	return strings.Join(rows, "\n")
}

func privacyServiceRows(services []config.ThirdPartyService) string {
	rows := make([]string, 0, len(services))
	for _, item := range services {
		rows = append(rows, item.Name+"|"+item.Purpose+"|"+item.DataSent+"|"+item.PolicyURL)
	}
	return strings.Join(rows, "\n")
}

func (h *Handler) privacySettingsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	data := privacySettingsData{Privacy: h.config.Server.Privacy, Sharing: privacyTextRows(h.config.Server.Privacy.Data.Sharing), Services: privacyServiceRows(h.config.Server.Privacy.ThirdParty.Services), Extension: h.privacyExtension()}
	page := h.page(w, r, "Privacy settings", data)
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = "Privacy settings saved."
	}
	if err := h.templates.Render(w, http.StatusOK, "adminprivacy", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) savePrivacySettings(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderPrivacySettingsError(w, r, http.StatusBadRequest, h.config.Server.Privacy, "")
		return
	}
	extension := strings.TrimSpace(r.PostFormValue("operator_privacy_content"))
	previous := h.config.Server.Privacy
	candidate := previous
	candidate.Data.Sold = r.PostFormValue("data_sold") == "on"
	candidate.Data.StoredOnServer = true
	candidate.Retention.Period = strings.TrimSpace(r.PostFormValue("retention_period"))
	candidate.Retention.ExportAvailable = r.PostFormValue("retention_export") == "on"
	candidate.Retention.DeletionAvailable = r.PostFormValue("retention_deletion") == "on"
	candidate.Consent.ShowUntilAcknowledged = r.PostFormValue("consent_show") == "on"
	candidate.Consent.ShowPreferences = r.PostFormValue("consent_show_preferences") == "on"
	candidate.Consent.PreferencesText = strings.TrimSpace(r.PostFormValue("consent_preferences_text"))
	candidate.Consent.Message = strings.TrimSpace(r.PostFormValue("consent_message"))
	if candidate.Data.Sold {
		candidate.Consent.MessageIfSold = strings.TrimSpace(r.PostFormValue("consent_message_sold"))
	}
	candidate.Consent.Policy.Text = strings.TrimSpace(r.PostFormValue("policy_text"))
	candidate.Consent.Policy.URL = strings.TrimSpace(r.PostFormValue("policy_url"))
	candidate.Consent.Policy.Version = strings.TrimSpace(r.PostFormValue("policy_version"))
	candidate.Consent.Buttons.Accept = strings.TrimSpace(r.PostFormValue("button_accept"))
	candidate.Consent.Buttons.Decline = strings.TrimSpace(r.PostFormValue("button_decline"))
	candidate.Cookies.Essential.Enabled = true
	candidate.Cookies.Essential.Description = strings.TrimSpace(r.PostFormValue("cookie_essential"))
	candidate.Cookies.Preferences.Enabled = r.PostFormValue("cookie_preferences_enabled") == "on"
	candidate.Cookies.Preferences.Description = strings.TrimSpace(r.PostFormValue("cookie_preferences"))
	candidate.Cookies.Analytics.Enabled = r.PostFormValue("cookie_analytics_enabled") == "on"
	candidate.Cookies.Analytics.Description = strings.TrimSpace(r.PostFormValue("cookie_analytics"))
	candidate.Cookies.Analytics.DescriptionSuffixNotSold = strings.TrimSpace(r.PostFormValue("cookie_analytics_not_sold"))
	candidate.Cookies.Analytics.DescriptionSuffixSold = strings.TrimSpace(r.PostFormValue("cookie_analytics_sold"))
	sharing, err := parseSharingRows(r.PostFormValue("sharing"))
	if err != nil {
		h.renderPrivacySettingsError(w, r, http.StatusBadRequest, candidate, extension)
		return
	}
	candidate.Data.Sharing = sharing
	services, err := parsePrivacyServiceRows(r.PostFormValue("services"))
	if err != nil {
		h.renderPrivacySettingsError(w, r, http.StatusBadRequest, candidate, extension)
		return
	}
	candidate.ThirdParty.Services = services
	entry := config.BrandingContent{Format: "md", Body: config.LocalizedBody{Text: extension, Present: true}}
	if err := validatePrivacySettings(candidate); err != nil || !validPageContent("privacy", entry) {
		h.renderPrivacySettingsError(w, r, http.StatusBadRequest, candidate, extension)
		return
	}
	previousContent := h.config.Server.Branding.Content
	nextContent := make(map[string]config.BrandingContent, len(previousContent)+1)
	for key, value := range previousContent {
		nextContent[key] = value
	}
	nextContent["privacy"] = entry
	h.config.Server.Privacy = candidate
	h.config.Server.Branding.Content = nextContent
	if err := h.config.Save(); err != nil {
		h.config.Server.Privacy = previous
		h.config.Server.Branding.Content = previousContent
		h.renderPrivacySettingsError(w, r, http.StatusInternalServerError, previous, extension)
		return
	}
	if h.audit != nil {
		h.audit("admin.privacy.updated", admin.Username, map[string]any{"data_sold": candidate.Data.Sold, "third_party_services": len(services), "extension_bytes": len(extension)}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/privacy?saved=1")
}

func (h *Handler) previewPrivacySettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	if parseForm(r) != nil {
		h.renderPrivacySettingsError(w, r, http.StatusBadRequest, h.config.Server.Privacy, "")
		return
	}
	body := r.PostFormValue("operator_privacy_content")
	rendered, err := markdown.RenderOperator("md", body, false)
	if err != nil {
		h.renderPrivacySettingsError(w, r, http.StatusBadRequest, h.config.Server.Privacy, body)
		return
	}
	privacy := h.config.Server.Privacy
	soldPreview := r.PostFormValue("sold_preview")
	if soldPreview == "sold" {
		privacy.Data.Sold = true
	}
	if soldPreview == "not_sold" {
		privacy.Data.Sold = false
	}
	h.previewPrivacyPage(w, r, "md", rendered, privacy, soldPreview)
}

func parseSharingRows(value string) ([]config.SharingCondition, error) {
	rows := strings.Split(strings.TrimSpace(value), "\n")
	result := make([]config.SharingCondition, 0, len(rows))
	if len(rows) == 1 && rows[0] == "" {
		return result, nil
	}
	if len(rows) > 100 {
		return nil, fmt.Errorf("too many sharing conditions")
	}
	for _, row := range rows {
		fields := strings.SplitN(strings.TrimSpace(row), "|", 3)
		if len(fields) != 3 || fields[0] == "" || fields[1] == "" || fields[2] == "" {
			return nil, fmt.Errorf("sharing rows require condition|when|data")
		}
		result = append(result, config.SharingCondition{Condition: fields[0], When: fields[1], Data: fields[2]})
	}
	return result, nil
}

func parsePrivacyServiceRows(value string) ([]config.ThirdPartyService, error) {
	rows := strings.Split(strings.TrimSpace(value), "\n")
	result := make([]config.ThirdPartyService, 0, len(rows))
	if len(rows) == 1 && rows[0] == "" {
		return result, nil
	}
	if len(rows) > 100 {
		return nil, fmt.Errorf("too many third-party services")
	}
	for _, row := range rows {
		fields := strings.SplitN(strings.TrimSpace(row), "|", 4)
		if len(fields) != 4 || fields[0] == "" || fields[1] == "" {
			return nil, fmt.Errorf("service rows require name|purpose|data_sent|policy_url")
		}
		result = append(result, config.ThirdPartyService{Name: fields[0], Purpose: fields[1], DataSent: fields[2], PolicyURL: fields[3]})
	}
	return result, nil
}

func validatePrivacySettings(value config.Privacy) error {
	fields := []string{value.Retention.Period, value.Consent.Message, value.Consent.MessageIfSold, value.Consent.PreferencesText, value.Consent.Policy.Text, value.Consent.Policy.URL, value.Consent.Policy.Version, value.Consent.Buttons.Accept, value.Consent.Buttons.Decline, value.Cookies.Essential.Description, value.Cookies.Preferences.Description, value.Cookies.Analytics.Description, value.Cookies.Analytics.DescriptionSuffixNotSold, value.Cookies.Analytics.DescriptionSuffixSold}
	for _, field := range fields {
		if !utf8.ValidString(field) || len(field) > 8192 {
			return fmt.Errorf("privacy field is invalid or too long")
		}
	}
	if value.Retention.Period == "" || value.Consent.Message == "" {
		return fmt.Errorf("retention period and consent message are required")
	}
	if value.Data.Sold && value.Consent.MessageIfSold == "" {
		return fmt.Errorf("the sold-data consent message is required")
	}
	if policy := strings.TrimSpace(value.Consent.Policy.URL); policy != "" && !validPrivacyURL(policy) {
		return fmt.Errorf("cookie policy URL must be HTTPS or a local path")
	}
	for _, service := range value.ThirdParty.Services {
		if !utf8.ValidString(service.Name+service.Purpose+service.DataSent+service.PolicyURL) || len(service.Name) > 200 || len(service.Purpose) > 1000 || len(service.DataSent) > 1000 || len(service.PolicyURL) > 2048 {
			return fmt.Errorf("third-party service field is invalid or too long")
		}
		if service.PolicyURL != "" && !validPrivacyURL(service.PolicyURL) {
			return fmt.Errorf("third-party policy URL must be HTTPS or a local path")
		}
	}
	return nil
}

func validPrivacyURL(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	return err == nil && (parsed.IsAbs() && parsed.Scheme == "https" || !parsed.IsAbs() && strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//"))
}

func (h *Handler) renderPrivacySettingsError(w http.ResponseWriter, r *http.Request, status int, privacy config.Privacy, extension string) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), status)
		return
	}
	data := privacySettingsData{Privacy: privacy, Sharing: privacyTextRows(privacy.Data.Sharing), Services: privacyServiceRows(privacy.ThirdParty.Services), Extension: extension}
	page := h.page(w, r, "Privacy settings", data)
	page.Error = h.translate(w, r, "admin_panel.settings_validation_error")
	if err := h.templates.Render(w, status, "adminprivacy", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) privacyExtension() string {
	for _, editor := range h.pageEditorValues() {
		if editor.Name == "privacy" {
			return editor.Body
		}
	}
	return ""
}
