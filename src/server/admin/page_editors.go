package admin

import (
	"html/template"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/markdown"
	"github.com/webappsgo/redxt/src/common/tracking"
	"github.com/webappsgo/redxt/src/config"
)

type pageEditor struct {
	Name    string
	Format  string
	Body    string
	Preview template.HTML
}

type pageEditorsData struct {
	Editors []pageEditor
}

func (h *Handler) pageEditorsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	editors := h.pageEditorValues()
	page := h.page(w, r, h.translate(w, r, "admin_pages.title"), pageEditorsData{Editors: editors})
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_pages.saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminpageeditors", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) pageEditorValues() []pageEditor {
	names := []string{"about", "privacy", "terms", "footer"}
	result := make([]pageEditor, 0, len(names))
	for _, name := range names {
		entry, ok := h.config.Server.Branding.Content[name]
		format := entry.Format
		if format == "" {
			format = "md"
		}
		body := entry.Body.Text
		if entry.Body.IsMap {
			body = entry.Body.Translations["default"]
			if body == "" {
				keys := make([]string, 0, len(entry.Body.Translations))
				for key := range entry.Body.Translations {
					keys = append(keys, key)
				}
				sort.Strings(keys)
				if len(keys) > 0 {
					body = entry.Body.Translations[keys[0]]
				}
			}
		}
		if !ok {
			body = ""
		}
		result = append(result, pageEditor{Name: name, Format: format, Body: body})
	}
	return result
}

func (h *Handler) savePageEditor(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	name := pageEditorName(r)
	if !validEditorPage(name) || parseForm(r) != nil {
		h.renderPageEditorError(w, r, http.StatusBadRequest, "admin_panel.form_error", pageEditor{Name: name})
		return
	}
	format := strings.TrimSpace(r.PostFormValue("format"))
	if name == "footer" {
		format = "html"
	}
	if format == "" {
		format = "md"
	}
	body := r.PostFormValue("body")
	entry := config.BrandingContent{Format: format, Body: config.LocalizedBody{Text: body, Present: true}}
	if !validPageContent(name, entry) || !utf8.ValidString(body) {
		h.renderPageEditorError(w, r, http.StatusBadRequest, "admin_panel.settings_validation_error", pageEditor{Name: name, Format: format, Body: body})
		return
	}
	previous := h.config.Server.Branding.Content
	next := make(map[string]config.BrandingContent, len(previous)+1)
	for key, value := range previous {
		next[key] = value
	}
	next[name] = entry
	h.config.Server.Branding.Content = next
	if err := h.config.Save(); err != nil {
		h.config.Server.Branding.Content = previous
		h.renderPageEditorError(w, r, http.StatusInternalServerError, "admin_panel.settings_save_error", pageEditor{Name: name, Format: format, Body: body})
		return
	}
	if h.audit != nil {
		h.audit("admin.pages."+name, admin.Username, map[string]any{"bytes": len(body), "format": format}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/pages?saved=1")
}

func (h *Handler) resetPageEditor(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	name := pageEditorName(r)
	if !validEditorPage(name) || parseForm(r) != nil {
		h.renderPageEditorError(w, r, http.StatusBadRequest, "admin_panel.form_error", pageEditor{Name: name})
		return
	}
	previous := h.config.Server.Branding.Content
	if _, exists := previous[name]; exists {
		next := make(map[string]config.BrandingContent, len(previous)-1)
		for key, value := range previous {
			if key != name {
				next[key] = value
			}
		}
		h.config.Server.Branding.Content = next
		if err := h.config.Save(); err != nil {
			h.config.Server.Branding.Content = previous
			h.renderPageEditorError(w, r, http.StatusInternalServerError, "admin_panel.settings_save_error", pageEditor{Name: name})
			return
		}
	}
	if h.audit != nil {
		h.audit("admin.pages."+name+".reset", admin.Username, nil, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/pages?saved=1")
}

func (h *Handler) previewPageEditor(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	name := pageEditorName(r)
	if !validEditorPage(name) || parseForm(r) != nil {
		h.renderPageEditorError(w, r, http.StatusBadRequest, "admin_panel.form_error", pageEditor{Name: name})
		return
	}
	format := strings.TrimSpace(r.PostFormValue("format"))
	if name == "footer" {
		format = "html"
	}
	if format == "" {
		format = "md"
	}
	body := r.PostFormValue("body")
	preview, err := markdown.RenderOperator(format, body, name == "footer")
	if err != nil || len(body) > 256*1024 || !utf8.ValidString(body) {
		h.renderPageEditorError(w, r, http.StatusBadRequest, "admin_panel.settings_validation_error", pageEditor{Name: name, Format: format, Body: body})
		return
	}
	if name == "privacy" {
		h.previewPrivacyPage(w, r, format, preview, h.config.Server.Privacy, r.PostFormValue("sold_preview"))
		return
	}
	editors := h.pageEditorValues()
	for index := range editors {
		if editors[index].Name == name {
			editors[index].Format = format
			editors[index].Body = body
			editors[index].Preview = preview
		}
	}
	page := h.page(w, r, h.translate(w, r, "admin_pages.title"), pageEditorsData{Editors: editors})
	if err := h.templates.Render(w, http.StatusOK, "adminpageeditors", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

type privacyPreviewData struct {
	Privacy            config.Privacy
	Overlay            bool
	TrackingEnabled    bool
	TrackingName       string
	TrackingID         string
	BuildDateTime      string
	DPOName            string
	DPOEmail           string
	HTTPS              bool
	PrivacySignal      string
	ConsentPreferences bool
	ConsentAnalytics   bool
	CCPAOptedOut       bool
	MorePages          []struct{ Title, Path string }
	Content            privacyPreviewContent
}

type privacyPreviewContent struct {
	DataCollection template.HTML
	DataUsage      template.HTML
	DataSecurity   template.HTML
}

func (h *Handler) previewPrivacyPage(w http.ResponseWriter, r *http.Request, format string, rendered template.HTML, privacy config.Privacy, soldPreview string) {
	if soldPreview == "sold" {
		privacy.Data.Sold = true
	}
	if soldPreview == "not_sold" {
		privacy.Data.Sold = false
	}
	lang := requestLanguage(h.config, w, r)
	dataCollectionSource := i18n.Translate(lang, "public.privacy.content_collection")
	dataUsageSource := i18n.Translate(lang, "public.privacy.content_usage")
	if privacy.Data.Sold {
		dataUsageSource = i18n.Translate(lang, "public.privacy.content_usage_sold")
	}
	dataSecuritySource := i18n.Translate(lang, "public.privacy.content_security")
	dataCollection, _ := markdown.RenderOperator("md", dataCollectionSource, false)
	dataUsage, _ := markdown.RenderOperator("md", dataUsageSource, false)
	dataSecurity, _ := markdown.RenderOperator("md", dataSecuritySource, false)
	trackingSnippet, trackingEnabled := tracking.Build(h.config.Server.Tracking)
	dpoName := strings.TrimSpace(h.config.Server.Contact.DPO.Name)
	dpoEmail := strings.TrimSpace(h.config.Server.Contact.DPO.Email)
	if dpoEmail == "" {
		dpoEmail = strings.TrimSpace(h.config.Server.Contact.General.Email)
	}
	page := h.page(w, r, h.translate(w, r, "public.pages.privacy"), privacyPreviewData{
		Privacy: privacy, BuildDateTime: "Preview", DPOName: dpoName, DPOEmail: dpoEmail,
		TrackingEnabled: trackingEnabled, TrackingName: trackingSnippet.Name, TrackingID: h.config.Server.Tracking.ID,
		HTTPS: h.isHTTPS != nil && h.isHTTPS(r), PrivacySignal: h.privacySignal(r),
		Content:            privacyPreviewContent{DataCollection: dataCollection, DataUsage: dataUsage, DataSecurity: dataSecurity},
		ConsentPreferences: false, ConsentAnalytics: false,
	})
	page.Base = ""
	page.RequestPath = "/server/privacy"
	page.ConsentBanner = true
	page.ConsentMessage = privacy.Consent.Message
	if privacy.Data.Sold {
		page.ConsentMessage = privacy.Consent.MessageIfSold
	}
	page.ConsentPolicyURL = privacy.Consent.PolicyURL
	page.PrivacySignal = ""
	page.GlobalPrivacyControl = false
	page.OperatorContent = map[string]template.HTML{"privacy": rendered}
	page.OperatorContentPresent = map[string]bool{"privacy": true}
	page.Notice = h.translate(w, r, "admin_pages.preview_button") + " — " + format
	if err := h.templates.Render(w, http.StatusOK, "privacy", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) renderPageEditorError(w http.ResponseWriter, r *http.Request, status int, message string, item pageEditor) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, message), status)
		return
	}
	editors := h.pageEditorValues()
	for index := range editors {
		if editors[index].Name == item.Name {
			editors[index].Format, editors[index].Body = item.Format, item.Body
		}
	}
	page := h.page(w, r, h.translate(w, r, "admin_pages.title"), pageEditorsData{Editors: editors})
	page.Error = h.translate(w, r, message)
	if err := h.templates.Render(w, status, "adminpageeditors", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func validEditorPage(name string) bool {
	return name == "about" || name == "privacy" || name == "terms" || name == "footer"
}

func pageEditorName(r *http.Request) string {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 2 {
		return ""
	}
	index := len(parts) - 1
	if parts[index] == "preview" || parts[index] == "reset" {
		index--
	}
	return parts[index]
}
