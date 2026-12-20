package admin

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/common/domain"
	"github.com/webappsgo/redxt/src/config"
)

type urlSettingsPageData struct {
	PublicOrigin         string
	PublicOriginSource   string
	PublicOriginReadOnly bool
	Learning             bool
	LearningReadOnly     bool
	MinSamples           int
	MinSamplesReadOnly   bool
	SampleWindow         string
	SampleWindowReadOnly bool
	LogChanges           bool
	LogChangesReadOnly   bool
	LiveReload           bool
	LiveReloadReadOnly   bool
	DetectedDomains      []string
	InferredWildcard     string
	ShowHTTPOriginNotice bool
	Error                string
}

func (h *Handler) urlSettingsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	data := h.urlSettingsPageData(w, r)
	page := h.page(w, r, h.translate(w, r, "admin_url.title"), data)
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_panel.settings_saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminurl", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) saveURLSettingsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		h.renderURLSettingsError(w, r, http.StatusBadRequest, h.translate(w, r, "admin_url.invalid_form"))
		return
	}
	previousOrigin, previousDetection := h.config.Server.PublicOrigin, h.config.Server.URLDetection
	origin := previousOrigin
	if !h.config.SourceReadOnly("server.public_origin") {
		origin = strings.TrimSpace(r.PostFormValue("public_origin"))
		if origin != "" && !config.ValidPublicOrigin(origin) {
			h.renderURLSettingsError(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_url.invalid_public_origin"))
			return
		}
	}
	settings := h.config.Server.URLDetection
	if !h.config.SourceReadOnly("server.url_detection.learning") {
		settings.Learning = r.PostFormValue("learning") == "on"
	}
	if !h.config.SourceReadOnly("server.url_detection.min_samples") {
		value, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("min_samples")))
		if err != nil || value < 1 {
			h.renderURLSettingsError(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_url.invalid_min_samples"))
			return
		}
		settings.MinSamples = value
	}
	if !h.config.SourceReadOnly("server.url_detection.sample_window") {
		value := strings.TrimSpace(r.PostFormValue("sample_window"))
		parsed, err := config.ParseDuration(value)
		if err != nil || parsed <= 0 {
			h.renderURLSettingsError(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_url.invalid_sample_window"))
			return
		}
		settings.SampleWindow = config.Duration(parsed)
	}
	if !h.config.SourceReadOnly("server.url_detection.log_changes") {
		settings.LogChanges = r.PostFormValue("log_changes") == "on"
	}
	if !h.config.SourceReadOnly("server.url_detection.live_reload") {
		settings.LiveReload = r.PostFormValue("live_reload") == "on"
	}
	h.config.Server.PublicOrigin, h.config.Server.URLDetection = origin, settings
	if err := h.config.Save(); err != nil {
		h.config.Server.PublicOrigin, h.config.Server.URLDetection = previousOrigin, previousDetection
		h.renderURLSettingsError(w, r, http.StatusInternalServerError, h.translate(w, r, "admin_url.save_error"))
		return
	}
	if h.publicURLs != nil {
		h.publicURLs.SetURLSettings(h.config.Server.PublicOrigin, h.config.Server.URLDetection)
	}
	if h.audit != nil {
		h.audit("config.updated", admin.Username, map[string]any{"variables": []string{
			"server.public_origin", "server.url_detection",
		}}, true)
	}
	http.Redirect(w, r, h.config.AdminBasePath()+"/url?saved=1", http.StatusSeeOther)
}

func (h *Handler) renderURLSettingsError(w http.ResponseWriter, r *http.Request, status int, message string) {
	data := h.urlSettingsPageData(w, r)
	data.Error = message
	page := h.page(w, r, h.translate(w, r, "admin_url.title"), data)
	if err := h.templates.Render(w, status, "adminurl", page); err != nil {
		http.Error(w, message, status)
	}
}

func (h *Handler) urlSettingsPageData(w http.ResponseWriter, r *http.Request) urlSettingsPageData {
	settings := h.config.Server.URLDetection
	detected := domain.NormalizeList(config.Domain())
	if h.publicURLs != nil {
		detected = append(detected, h.publicURLs.LearnedHosts()...)
	}
	wildcard, showNotice := "", h.config.Server.PublicOrigin == ""
	if h.publicURLs != nil {
		wildcard = h.publicURLs.WildcardDomain()
		proto, _, _ := h.publicURLs.URLVars(nil)
		showNotice = showNotice && proto == "http"
	}
	return urlSettingsPageData{
		PublicOrigin: h.config.Server.PublicOrigin, PublicOriginSource: h.settingSource(w, r, "server.public_origin"),
		PublicOriginReadOnly: h.config.SourceReadOnly("server.public_origin"),
		Learning:             settings.Learning, LearningReadOnly: h.config.SourceReadOnly("server.url_detection.learning"),
		MinSamples: settings.MinSamples, MinSamplesReadOnly: h.config.SourceReadOnly("server.url_detection.min_samples"),
		SampleWindow: settings.SampleWindow.String(), SampleWindowReadOnly: h.config.SourceReadOnly("server.url_detection.sample_window"),
		LogChanges: settings.LogChanges, LogChangesReadOnly: h.config.SourceReadOnly("server.url_detection.log_changes"),
		LiveReload: settings.LiveReload, LiveReloadReadOnly: h.config.SourceReadOnly("server.url_detection.live_reload"),
		DetectedDomains: detected, InferredWildcard: wildcard, ShowHTTPOriginNotice: showNotice,
	}
}
