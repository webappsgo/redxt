package admin

import (
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/common/domain"
	"github.com/webappsgo/redxt/src/config"
)

type urlSettingsPageData struct {
	PublicOrigin         string
	PublicOriginSource   string
	PublicOriginReadOnly bool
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
	previousOrigin := h.config.Server.PublicOrigin
	origin := previousOrigin
	if !h.config.SourceReadOnly("server.public_origin") {
		origin = strings.TrimSpace(r.PostFormValue("public_origin"))
		if origin != "" && !config.ValidPublicOrigin(origin) {
			h.renderURLSettingsError(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_url.invalid_public_origin"))
			return
		}
	}
	h.config.Server.PublicOrigin = origin
	if err := h.config.Save(); err != nil {
		h.config.Server.PublicOrigin = previousOrigin
		h.renderURLSettingsError(w, r, http.StatusInternalServerError, h.translate(w, r, "admin_url.save_error"))
		return
	}
	if h.publicURLs != nil {
		h.publicURLs.SetPublicOrigin(origin)
	}
	if h.audit != nil && previousOrigin != origin {
		h.audit("config.updated", admin.Username, map[string]any{"variables": []string{"server.public_origin"}}, true)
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
		DetectedDomains:      detected, InferredWildcard: wildcard, ShowHTTPOriginNotice: showNotice,
	}
}
