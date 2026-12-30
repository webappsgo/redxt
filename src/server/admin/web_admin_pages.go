package admin

import (
	"net/http"
	"net/mail"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

type webAdminPageData struct {
	CORS                  string
	ClearSiteDataLogout   bool
	ClearSiteDataDelete   bool
	ClearSiteDataConsent  bool
	ClearSiteDataContexts bool
	RootHealthEnabled     bool
	RobotsAllow           []string
	RobotsDeny            []string
	ReportURL             string
	Email                 string
	Keyservers            []string
	Expires               string
	SitemapURL            string
	SecurityPreview       string
	WellKnown             []wellKnownPageEntry
	Error                 string
}

type wellKnownPageEntry struct {
	Name, URL, Source, Status, Preview string
	Required                           bool
}

func (h *Handler) webAdminIndexPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	h.renderWebAdminPage(w, r, http.StatusOK, "adminwebindex", h.translate(w, r, "admin_web.title"), h.webAdminData(r))
}

func (h *Handler) saveWebAdminSettingsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderWebAdminError(w, r, "adminwebindex", "admin_web.title", h.webAdminData(r), http.StatusBadRequest, "admin_web.invalid_form")
		return
	}
	cors := strings.TrimSpace(r.PostFormValue("cors"))
	if err := config.ValidateCORS(cors); err != nil {
		h.renderWebAdminError(w, r, "adminwebindex", "admin_web.title", h.webAdminData(r), http.StatusUnprocessableEntity, "admin_web.invalid_settings")
		return
	}
	parseToggle := func(name string) (bool, error) {
		value := r.PostFormValue(name)
		if value == "" {
			return false, nil
		}
		return config.ParseBool(value, false)
	}
	logout, logoutErr := parseToggle("clear_site_data_on_logout")
	deleteAccount, deleteErr := parseToggle("clear_site_data_on_account_delete")
	consent, consentErr := parseToggle("clear_site_data_on_consent_withdrawal")
	contexts, contextsErr := parseToggle("clear_site_data_execution_contexts")
	rootHealth, rootErr := parseToggle("healthz_root_enabled")
	if logoutErr != nil || deleteErr != nil || consentErr != nil || contextsErr != nil || rootErr != nil {
		h.renderWebAdminError(w, r, "adminwebindex", "admin_web.title", h.webAdminData(r), http.StatusUnprocessableEntity, "admin_web.invalid_settings")
		return
	}
	previousCORS, previousHeaders, previousRoot := h.config.Web.CORS, h.config.Web.Headers, h.config.Server.Healthz.Root
	h.config.Web.CORS = cors
	h.config.Web.Headers.ClearSiteDataOnLogout = logout
	h.config.Web.Headers.ClearSiteDataOnAccountDelete = deleteAccount
	h.config.Web.Headers.ClearSiteDataOnConsentWithdrawal = consent
	h.config.Web.Headers.ClearSiteDataExecutionContexts = contexts
	h.config.Server.Healthz.Root.Enabled = rootHealth
	if err := h.config.Save(); err != nil {
		h.config.Web.CORS, h.config.Web.Headers, h.config.Server.Healthz.Root = previousCORS, previousHeaders, previousRoot
		h.renderWebAdminError(w, r, "adminwebindex", "admin_web.title", h.webAdminData(r), http.StatusInternalServerError, "admin_web.save_error")
		return
	}
	if h.audit != nil {
		h.audit("config.updated", admin.Username, map[string]any{"variables": []string{"web.cors", "web.headers.clear_site_data_*", "healthz.root.enabled"}}, true)
	}
	h.redirectWebAdmin(w, r, "/web")
}

func (h *Handler) webAdminRobotsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	h.renderWebAdminPage(w, r, http.StatusOK, "adminwebrobots", h.translate(w, r, "admin_web.robots_title"), h.webAdminData(r))
}

func (h *Handler) saveWebAdminRobotsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderWebAdminError(w, r, "adminwebrobots", "admin_web.robots_title", h.webAdminData(r), http.StatusBadRequest, "admin_web.invalid_form")
		return
	}
	allow, deny := splitWebAdminLines(r.PostFormValue("allow")), splitWebAdminLines(r.PostFormValue("deny"))
	for _, group := range [][]string{allow, deny} {
		for _, value := range group {
			if !validRobotsAdminPath(value) {
				h.renderWebAdminError(w, r, "adminwebrobots", "admin_web.robots_title", h.webAdminData(r), http.StatusUnprocessableEntity, "admin_web.invalid_robot_path")
				return
			}
		}
	}
	previous := h.config.Web.Robots
	h.config.Web.Robots.Allow, h.config.Web.Robots.Deny = allow, deny
	if err := h.config.Save(); err != nil {
		h.config.Web.Robots = previous
		h.renderWebAdminError(w, r, "adminwebrobots", "admin_web.robots_title", h.webAdminData(r), http.StatusInternalServerError, "admin_web.save_error")
		return
	}
	if h.audit != nil {
		h.audit("config.updated", admin.Username, map[string]any{"variables": []string{"web.robots.allow", "web.robots.deny"}}, true)
	}
	h.redirectWebAdmin(w, r, "/web/robots")
}

func (h *Handler) webAdminSecurityPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	data := h.webAdminData(r)
	if h.wellKnownPreview != nil {
		_, body, _, _, err := h.wellKnownPreview(r, "security.txt")
		if err == nil {
			data.SecurityPreview = body
		}
	}
	h.renderWebAdminPage(w, r, http.StatusOK, "adminwebsecurity", h.translate(w, r, "admin_web.security_title"), data)
}

func (h *Handler) saveWebAdminSecurityPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderWebAdminError(w, r, "adminwebsecurity", "admin_web.security_title", h.webAdminData(r), http.StatusBadRequest, "admin_web.invalid_form")
		return
	}
	reportURL := strings.TrimSpace(r.PostFormValue("report_url"))
	email := strings.TrimSpace(r.PostFormValue("security_email"))
	keyservers := splitWebAdminLines(r.PostFormValue("keyservers"))
	expires, validExpiry := parseSecurityExpiryDate(strings.TrimSpace(r.PostFormValue("expires")))
	if !validSecurityReportURL(reportURL) || (email != "" && !validSecurityEmail(email)) || !validKeyservers(keyservers) || !validExpiry {
		h.renderWebAdminError(w, r, "adminwebsecurity", "admin_web.security_title", h.webAdminData(r), http.StatusUnprocessableEntity, "admin_web.invalid_security_settings")
		return
	}
	oldReport, oldEmail, oldKeyservers, oldExpires := h.config.Web.Security.ReportURL, h.config.Server.Contact.Security.Email, h.config.Web.Security.Keyservers, h.config.Web.Security.Expires
	h.config.Web.Security.ReportURL, h.config.Server.Contact.Security.Email = reportURL, email
	h.config.Web.Security.Keyservers, h.config.Web.Security.Expires = keyservers, expires
	if err := h.config.Save(); err != nil {
		h.config.Web.Security.ReportURL, h.config.Server.Contact.Security.Email = oldReport, oldEmail
		h.config.Web.Security.Keyservers, h.config.Web.Security.Expires = oldKeyservers, oldExpires
		h.renderWebAdminError(w, r, "adminwebsecurity", "admin_web.security_title", h.webAdminData(r), http.StatusInternalServerError, "admin_web.save_error")
		return
	}
	if h.audit != nil {
		h.audit("config.updated", admin.Username, map[string]any{"variables": []string{"web.security.report_url", "contact.security.email", "web.security.keyservers", "web.security.expires"}}, true)
	}
	h.redirectWebAdmin(w, r, "/web/security")
}

func (h *Handler) webAdminWellKnownPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	data := h.webAdminData(r)
	data.ReportURL = ""
	data.Email = ""
	for _, item := range []struct {
		name, path string
		required   bool
	}{{"security.txt", "/.well-known/security.txt", true}, {"llms.txt", "/.well-known/llms.txt", true}, {"pgp-key.asc", "/.well-known/pgp-key.asc", false}} {
		entry := wellKnownPageEntry{Name: item.name, URL: item.path, Required: item.required, Status: "unavailable"}
		if h.publicURLs != nil {
			entry.URL = h.publicURLs.BuildURL(r, item.path)
		}
		if h.wellKnownPreview != nil {
			contentType, body, source, status, err := h.wellKnownPreview(r, item.name)
			_ = contentType
			entry.Source = source
			if err == nil {
				if status == "available" {
					entry.Status = status
				}
				entry.Preview = body
			}
		}
		data.WellKnown = append(data.WellKnown, entry)
	}
	h.renderWebAdminPage(w, r, http.StatusOK, "adminwebwellknown", h.translate(w, r, "admin_web.well_known_title"), data)
}

func (h *Handler) webAdminData(r *http.Request) webAdminPageData {
	data := webAdminPageData{
		CORS:                  h.config.Web.CORS,
		ClearSiteDataLogout:   h.config.Web.Headers.ClearSiteDataOnLogout,
		ClearSiteDataDelete:   h.config.Web.Headers.ClearSiteDataOnAccountDelete,
		ClearSiteDataConsent:  h.config.Web.Headers.ClearSiteDataOnConsentWithdrawal,
		ClearSiteDataContexts: h.config.Web.Headers.ClearSiteDataExecutionContexts,
		RootHealthEnabled:     h.config.Server.Healthz.Root.Enabled,
		RobotsAllow:           append([]string(nil), h.config.Web.Robots.Allow...),
		RobotsDeny:            append([]string(nil), h.config.Web.Robots.Deny...),
		ReportURL:             h.config.Web.Security.ReportURL,
		Email:                 h.config.Server.Contact.Security.Email,
		Keyservers:            append([]string(nil), h.config.Web.Security.Keyservers...),
		Expires:               webSecurityExpiryDate(h.config.Web.Security.Expires),
	}
	if h.publicURLs != nil {
		data.SitemapURL = h.publicURLs.BuildURL(r, "/sitemap.xml")
	} else {
		data.SitemapURL = "/sitemap.xml"
	}
	return data
}

func (h *Handler) renderWebAdminPage(w http.ResponseWriter, r *http.Request, status int, name, title string, data webAdminPageData) {
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	page := h.page(w, r, title, data)
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_panel.settings_saved")
	}
	if err := h.templates.Render(w, status, name, page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) renderWebAdminError(w http.ResponseWriter, r *http.Request, name, titleKey string, data webAdminPageData, status int, messageKey string) {
	data.Error = h.translate(w, r, messageKey)
	h.renderWebAdminPage(w, r, status, name, h.translate(w, r, titleKey), data)
}

func (h *Handler) redirectWebAdmin(w http.ResponseWriter, r *http.Request, suffix string) {
	http.Redirect(w, r, h.config.AdminBasePath()+suffix+"?saved=1", http.StatusSeeOther)
}

func splitWebAdminLines(value string) []string {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			result = append(result, line)
		}
	}
	return result
}

func validRobotsAdminPath(value string) bool {
	return len(value) <= 2048 && strings.HasPrefix(value, "/") && !strings.ContainsAny(value, "?#") && !strings.Contains(value, "..") && (path.Clean(value) == value || path.Clean(value)+"/" == value)
}

func validSecurityReportURL(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Fragment == ""
}

func validSecurityEmail(value string) bool {
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value && strings.Contains(value, "@")
}

func validKeyservers(values []string) bool {
	return validWebKeyservers(values)
}

func parseSecurityExpiryDate(value string) (string, bool) {
	if value == "" {
		return "", true
	}
	parsed, err := time.Parse("2006-01-02", value)
	if err != nil {
		return "", false
	}
	expires := parsed.Add(24*time.Hour - time.Second)
	if !expires.After(time.Now().UTC()) {
		return "", false
	}
	return expires.Format(time.RFC3339), true
}

func webSecurityExpiryDate(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "{1year}" {
		return ""
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return ""
	}
	return parsed.UTC().Format("2006-01-02")
}
