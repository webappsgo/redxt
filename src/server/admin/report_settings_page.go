package admin

import (
	"math"
	"net/http"
	"strconv"
)

type browserReportSettingsPageData struct {
	Errors                  map[string]string
	RateLimitPerMinute      int
	RateLimitPerIPBurst     int
	CSPReportsEnabled       bool
	CSPReportsSampleRate    float64
	NELEnabled              bool
	NELMaxAgeSeconds        int
	NELIncludeSubdomains    bool
	NELSampleRate           float64
	ServerTimingInDebugOnly bool
	HonorGPC                bool
}

func (h *Handler) browserReportSettingsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_security.report_settings_title"), h.browserReportSettingsPageData())
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_security.settings_saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminsecurityreportsettings", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) browserReportSettingsPageData() browserReportSettingsPageData {
	return browserReportSettingsPageData{
		RateLimitPerMinute:      h.config.Web.Reports.RateLimitPerMinute,
		RateLimitPerIPBurst:     h.config.Web.Reports.RateLimitPerIPBurst,
		CSPReportsEnabled:       h.config.Web.CSP.ReportsEnabled,
		CSPReportsSampleRate:    h.config.Web.CSP.ReportsSampleRate,
		NELEnabled:              h.config.Web.Headers.NELEnabled,
		NELMaxAgeSeconds:        h.config.Web.Headers.NELMaxAgeSeconds,
		NELIncludeSubdomains:    h.config.Web.Headers.NELIncludeSubdomains,
		NELSampleRate:           h.config.Web.Headers.NELSampleRate,
		ServerTimingInDebugOnly: h.config.Web.Headers.ServerTimingInDebugOnly,
		HonorGPC:                h.config.Web.Headers.HonorGPC,
	}
}

func (h *Handler) saveBrowserReportSettingsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderBrowserReportSettingsPageError(w, r, http.StatusBadRequest)
		return
	}
	values := make(map[string]int, 3)
	for _, key := range []string{"web.reports.rate_limit_per_minute", "web.reports.rate_limit_per_ip_burst", "web.headers.nel_max_age_seconds"} {
		value, err := strconv.Atoi(formValue(r, key))
		if err != nil {
			h.renderBrowserReportSettingsPageError(w, r, http.StatusUnprocessableEntity, key)
			return
		}
		values[key] = value
	}
	floats := make(map[string]float64, 2)
	for _, key := range []string{"web.csp.reports_sample_rate", "web.headers.nel_sample_rate"} {
		value, err := strconv.ParseFloat(formValue(r, key), 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 1 {
			h.renderBrowserReportSettingsPageError(w, r, http.StatusUnprocessableEntity, key)
			return
		}
		floats[key] = value
	}
	if values["web.reports.rate_limit_per_minute"] < 1 || values["web.reports.rate_limit_per_minute"] > 60000 {
		h.renderBrowserReportSettingsPageError(w, r, http.StatusUnprocessableEntity, "web.reports.rate_limit_per_minute")
		return
	}
	if values["web.reports.rate_limit_per_ip_burst"] < 1 || values["web.reports.rate_limit_per_ip_burst"] > 10000 {
		h.renderBrowserReportSettingsPageError(w, r, http.StatusUnprocessableEntity, "web.reports.rate_limit_per_ip_burst")
		return
	}
	if values["web.headers.nel_max_age_seconds"] < 0 {
		h.renderBrowserReportSettingsPageError(w, r, http.StatusUnprocessableEntity, "web.headers.nel_max_age_seconds")
		return
	}
	reportRate := values["web.reports.rate_limit_per_minute"]
	reportBurst := values["web.reports.rate_limit_per_ip_burst"]
	nelMaxAge := values["web.headers.nel_max_age_seconds"]
	cspSampleRate := floats["web.csp.reports_sample_rate"]
	nelSampleRate := floats["web.headers.nel_sample_rate"]
	update := browserReportSettingsUpdate{Web: &browserReportWebSettingsUpdate{
		Reports: &browserReportsUpdate{
			RateLimitPerMinute:  &reportRate,
			RateLimitPerIPBurst: &reportBurst,
		},
		CSP: &browserCSPReportsUpdate{
			ReportsEnabled:    boolForm(r, "web.csp.reports_enabled"),
			ReportsSampleRate: &cspSampleRate,
		},
		Headers: &browserReportHeadersUpdate{
			ServerTimingInDebugOnly: boolForm(r, "web.headers.server_timing_in_debug_only"),
			HonorGPC:                boolForm(r, "web.headers.honor_gpc"),
			NELEnabled:              boolForm(r, "web.headers.nel_enabled"),
			NELMaxAgeSeconds:        &nelMaxAge,
			NELIncludeSubdomains:    boolForm(r, "web.headers.nel_include_subdomains"),
			NELSampleRate:           &nelSampleRate,
		},
	}}
	previous := *h.config
	if err := h.applyBrowserReportSettings(update); err != nil {
		*h.config = previous
		h.renderBrowserReportSettingsPageError(w, r, http.StatusUnprocessableEntity)
		return
	}
	if err := h.config.Save(); err != nil {
		*h.config = previous
		h.renderBrowserReportSettingsPageError(w, r, http.StatusInternalServerError)
		return
	}
	if h.audit != nil {
		h.audit("security.browser_report_settings_updated", admin.Username, map[string]any{"settings": h.browserReportSettings()}, true)
	}
	http.Redirect(w, r, h.config.AdminBasePath()+"/security/report-settings?saved=1", http.StatusSeeOther)
}

func (h *Handler) renderBrowserReportSettingsPageError(w http.ResponseWriter, r *http.Request, status int, fields ...string) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), status)
		return
	}
	data := h.browserReportSettingsPageData()
	if len(fields) > 0 {
		data.Errors = make(map[string]string, len(fields))
		for _, field := range fields {
			data.Errors[field] = h.translate(w, r, "admin_security.validation_error")
		}
	}
	page := h.page(w, r, h.translate(w, r, "admin_security.report_settings_title"), data)
	page.Error = h.translate(w, r, "admin_security.validation_error")
	if err := h.templates.Render(w, status, "adminsecurityreportsettings", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func validBrowserReportSampleRate(rate float64) bool {
	return !math.IsNaN(rate) && !math.IsInf(rate, 0) && rate >= 0 && rate <= 1
}
