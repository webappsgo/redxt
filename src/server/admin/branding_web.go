package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	brandingassets "github.com/webappsgo/redxt/src/common/branding"
	"github.com/webappsgo/redxt/src/config"
)

type adminBrandingData struct {
	Title, Tagline, Description, Logo, Favicon, OGImage  string
	TaglineTranslations, DescriptionTranslations         string
	Keywords, Author, TwitterHandle, TitleSeparator      string
	Canonical, Theme, Accent, MetaTags                   string
	Noindex, OpenGraphEnabled, TwitterEnabled            bool
	OpenGraphType, SiteName, TwitterCard, TwitterCreator string
	Google, Bing, Yandex, Baidu, Pinterest, Facebook     string
	CustomVerification                                   string
}

func (h *Handler) brandingPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	data := h.adminBrandingData()
	page := h.page(w, r, h.translate(w, r, "admin_branding.page_title"), data)
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_panel.settings_saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminbranding", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) adminBrandingData() adminBrandingData {
	b, seo := h.config.Server.Branding, h.config.Server.SEO
	meta, _ := json.MarshalIndent(seo.MetaTags, "", "  ")
	if len(seo.MetaTags) == 0 {
		meta = []byte("{}")
	}
	custom, _ := json.MarshalIndent(seo.Verification.Custom, "", "  ")
	taglineTranslations := localizedTextJSON(b.Tagline)
	descriptionTranslations := localizedTextJSON(b.Description)
	return adminBrandingData{
		Title: b.Title, Tagline: b.Tagline.Resolve(h.config.Server.I18n.DefaultLanguage, h.config.Server.I18n.DefaultLanguage),
		Description:         b.Description.Resolve(h.config.Server.I18n.DefaultLanguage, h.config.Server.I18n.DefaultLanguage),
		TaglineTranslations: taglineTranslations, DescriptionTranslations: descriptionTranslations,
		Logo: b.Logo, Favicon: b.Favicon, OGImage: seo.OpenGraph.Image,
		Keywords: strings.Join(seo.Keywords, ", "), Author: seo.Author, TwitterHandle: seo.Twitter.Site,
		TitleSeparator: seo.TitleSeparator, Canonical: seo.Canonical, Noindex: seo.Noindex,
		OpenGraphEnabled: seo.OpenGraph.Enabled, OpenGraphType: seo.OpenGraph.Type, SiteName: seo.OpenGraph.SiteName,
		TwitterEnabled: seo.Twitter.Enabled, TwitterCard: seo.Twitter.Card, TwitterCreator: seo.Twitter.Creator,
		Theme: h.config.Web.UI.Theme, Accent: h.config.Web.UI.Accent, MetaTags: string(meta),
		Google: seo.Verification.Google, Bing: seo.Verification.Bing, Yandex: seo.Verification.Yandex,
		Baidu: seo.Verification.Baidu, Pinterest: seo.Verification.Pinterest, Facebook: seo.Verification.Facebook,
		CustomVerification: string(custom),
	}
}

func localizedTextJSON(value config.LocalizedText) string {
	if !value.IsMap || len(value.Translations) == 0 {
		return "{}"
	}
	data, err := json.MarshalIndent(value.Translations, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(data)
}

func localizedTextFromForm(r *http.Request, field, text, defaultLanguage string, previous config.LocalizedText, supported []string) (config.LocalizedText, error) {
	values, exists := r.Form[field]
	if !exists {
		return previous, nil
	}
	if len(values) == 0 || strings.TrimSpace(values[0]) == "" {
		return config.LocalizedText{Text: text}, nil
	}
	var translations map[string]string
	if err := json.Unmarshal([]byte(values[0]), &translations); err != nil || translations == nil {
		return config.LocalizedText{}, errors.New("invalid localized text map")
	}
	if len(translations) == 0 {
		return config.LocalizedText{Text: text}, nil
	}
	allowed := make(map[string]bool, len(supported))
	for _, language := range supported {
		allowed[language] = true
	}
	for language, value := range translations {
		if (language != "default" && !allowed[language]) || len(value) > 4096 {
			return config.LocalizedText{}, errors.New("unsupported language or oversized localized text")
		}
	}
	translations[defaultLanguage] = text
	return config.LocalizedText{IsMap: true, Translations: translations}, nil
}

func (h *Handler) saveBrandingPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseMultipartForm(maxFormBytes); err != nil {
		h.renderBrandingError(w, r, http.StatusBadRequest, "Invalid form data", adminBrandingData{})
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	previous := h.config.Server.Branding
	previousSEO := h.config.Server.SEO
	previousUI := h.config.Web.UI
	data := h.adminBrandingData()
	data.Title = strings.TrimSpace(r.PostFormValue("title"))
	data.Tagline = strings.TrimSpace(r.PostFormValue("tagline"))
	data.Description = strings.TrimSpace(r.PostFormValue("description"))
	data.TaglineTranslations = r.PostFormValue("tagline_translations")
	data.DescriptionTranslations = r.PostFormValue("description_translations")
	data.Author = strings.TrimSpace(r.PostFormValue("author"))
	data.OGImage = strings.TrimSpace(r.PostFormValue("seo.opengraph.image"))
	data.TwitterHandle = strings.TrimSpace(r.PostFormValue("seo.twitter.site"))
	data.TitleSeparator = r.PostFormValue("title_separator")
	data.Canonical = strings.TrimSpace(r.PostFormValue("seo.canonical_url"))
	data.Theme = strings.TrimSpace(r.PostFormValue("theme"))
	data.Accent = strings.TrimSpace(r.PostFormValue("accent"))
	data.Keywords = strings.TrimSpace(r.PostFormValue("keywords"))
	data.MetaTags = r.PostFormValue("meta_tags")
	data.Noindex = r.PostFormValue("noindex") == "on"
	data.OpenGraphEnabled = r.PostFormValue("opengraph_enabled") == "on"
	data.OpenGraphType = strings.TrimSpace(r.PostFormValue("opengraph_type"))
	data.SiteName = strings.TrimSpace(r.PostFormValue("opengraph_site_name"))
	data.TwitterEnabled = r.PostFormValue("twitter_enabled") == "on"
	data.TwitterCard = strings.TrimSpace(r.PostFormValue("twitter_card"))
	data.TwitterCreator = strings.TrimSpace(r.PostFormValue("twitter_creator"))
	data.Google = strings.TrimSpace(r.PostFormValue("verify_google"))
	data.Bing = strings.TrimSpace(r.PostFormValue("verify_bing"))
	data.Yandex = strings.TrimSpace(r.PostFormValue("verify_yandex"))
	data.Baidu = strings.TrimSpace(r.PostFormValue("verify_baidu"))
	data.Pinterest = strings.TrimSpace(r.PostFormValue("verify_pinterest"))
	data.Facebook = strings.TrimSpace(r.PostFormValue("verify_facebook"))
	data.CustomVerification = r.PostFormValue("verify_custom")
	if !validBrandingForm(data) {
		h.renderBrandingError(w, r, http.StatusBadRequest, "One or more branding values are invalid", data)
		return
	}
	var meta map[string]string
	if err := json.Unmarshal([]byte(data.MetaTags), &meta); err != nil || meta == nil || len(meta) > 20 {
		h.renderBrandingError(w, r, http.StatusBadRequest, "Meta tags must be a JSON object with at most 20 entries", data)
		return
	}
	for name, value := range meta {
		if !validMetaTagName(name) || len(value) > 4096 || isGeneratedMetaTag(name) {
			h.renderBrandingError(w, r, http.StatusBadRequest, "A meta tag name or value is invalid", data)
			return
		}
	}
	var custom []config.MetaTag
	if strings.TrimSpace(data.CustomVerification) != "" {
		if err := json.Unmarshal([]byte(data.CustomVerification), &custom); err != nil || len(custom) > 20 {
			h.renderBrandingError(w, r, http.StatusBadRequest, "Custom verification entries must be a JSON array", data)
			return
		}
		for _, entry := range custom {
			if !validMetaTagName(entry.Name) || len(entry.Content) > 4096 {
				h.renderBrandingError(w, r, http.StatusBadRequest, "A verification meta tag is invalid", data)
				return
			}
		}
	}
	tagline, err := localizedTextFromForm(r, "tagline_translations", data.Tagline, h.config.Server.I18n.DefaultLanguage, previous.Tagline, h.config.Server.I18n.Supported)
	if err != nil {
		h.renderBrandingError(w, r, http.StatusBadRequest, "Tagline translations must be a JSON object of supported language tags", data)
		return
	}
	description, err := localizedTextFromForm(r, "description_translations", data.Description, h.config.Server.I18n.DefaultLanguage, previous.Description, h.config.Server.I18n.Supported)
	if err != nil {
		h.renderBrandingError(w, r, http.StatusBadRequest, "Description translations must be a JSON object of supported language tags", data)
		return
	}
	assets := make([]string, 0, 3)
	for _, image := range []struct {
		field, value string
	}{
		{field: "logo_file", value: "logo"}, {field: "favicon_file", value: "favicon"}, {field: "og_image_file", value: "og_image"},
	} {
		name, created, err := h.saveBrandingUpload(r, image.field)
		if err != nil {
			for _, path := range assets {
				_ = os.Remove(path)
			}
			status := http.StatusBadRequest
			if errors.Is(err, errBrandingImageTooLarge) {
				status = http.StatusRequestEntityTooLarge
			}
			h.renderBrandingError(w, r, status, err.Error(), data)
			return
		}
		if created != "" {
			imageData, variantErr := os.ReadFile(created)
			var variants []string
			if variantErr == nil {
				variants, variantErr = brandingassets.GenerateVariants(filepath.Join(h.cacheDir, "branding-images"), imageData, image.value)
			}
			if variantErr != nil {
				_ = os.Remove(created)
				for _, path := range assets {
					_ = os.Remove(path)
				}
				h.renderBrandingError(w, r, http.StatusInternalServerError, "Unable to generate branding image sizes", data)
				return
			}
			assets = append(assets, created)
			assets = append(assets, variants...)
			switch image.value {
			case "logo":
				data.Logo = name
			case "favicon":
				data.Favicon = name
			case "og_image":
				data.OGImage = name
			}
		}
	}
	for key, value := range map[string]string{"logo": data.Logo, "favicon": data.Favicon, "seo.opengraph.image": data.OGImage} {
		if !formImageValueValid(h.dataDir, value) {
			for _, path := range assets {
				_ = os.Remove(path)
			}
			h.renderBrandingError(w, r, http.StatusBadRequest, "Image values must be HTTPS URLs, supported data URIs, or existing asset files", data)
			return
		}
		_ = key
	}
	branding := &h.config.Server.Branding
	branding.Title = data.Title
	branding.Tagline = tagline
	branding.Description = description
	branding.Logo, branding.Favicon = data.Logo, data.Favicon
	seo := &h.config.Server.SEO
	seo.Keywords = splitKeywords(data.Keywords)
	seo.Author, seo.OpenGraph.Image, seo.Twitter.Site = data.Author, data.OGImage, data.TwitterHandle
	seo.TitleSeparator, seo.MetaTags, seo.Canonical = data.TitleSeparator, meta, data.Canonical
	seo.Noindex = data.Noindex
	seo.OpenGraph = config.OpenGraph{Enabled: data.OpenGraphEnabled, Image: data.OGImage, Type: data.OpenGraphType, SiteName: data.SiteName}
	seo.Twitter = config.TwitterCard{Enabled: data.TwitterEnabled, Card: data.TwitterCard, Site: data.TwitterHandle, Creator: data.TwitterCreator}
	seo.Verification = config.Verification{Google: data.Google, Bing: data.Bing, Yandex: data.Yandex, Baidu: data.Baidu, Pinterest: data.Pinterest, Facebook: data.Facebook, Custom: custom}
	h.config.Web.UI = config.WebUI{Theme: data.Theme, Accent: data.Accent}
	_ = h.config.Validate()
	if err := h.config.Save(); err != nil {
		h.config.Server.Branding, h.config.Server.SEO, h.config.Web.UI = previous, previousSEO, previousUI
		for _, path := range assets {
			_ = os.Remove(path)
		}
		h.renderBrandingError(w, r, http.StatusInternalServerError, "Unable to save branding settings", data)
		return
	}
	if h.audit != nil {
		h.audit("admin.branding.update", admin.Username, map[string]any{"fields": []string{"branding", "seo", "branding.theme", "branding.accent"}}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/branding?saved=1")
}

var errBrandingImageTooLarge = errors.New("each image must be at most 256 KiB")

func (h *Handler) saveBrandingUpload(r *http.Request, field string) (string, string, error) {
	file, header, err := r.FormFile(field)
	if errors.Is(err, http.ErrMissingFile) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	defer func() { _ = file.Close() }()
	if header.Size > maxBrandingImageBytes {
		return "", "", errBrandingImageTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBrandingImageBytes+1))
	if err != nil {
		return "", "", err
	}
	if len(data) > maxBrandingImageBytes {
		return "", "", errBrandingImageTooLarge
	}
	extension, err := brandingImageExtension(data, header.Filename)
	if err != nil {
		return "", "", err
	}
	assets := filepath.Join(h.dataDir, "assets")
	if h.dataDir == "" {
		return "", "", errors.New("asset storage is unavailable")
	}
	if err := os.MkdirAll(assets, 0o700); err != nil {
		return "", "", err
	}
	info, err := os.Stat(assets)
	if err != nil || !info.IsDir() {
		return "", "", errors.New("asset storage path is invalid")
	}
	if err := os.Chmod(assets, 0o700); err != nil {
		return "", "", err
	}
	name := uuid.NewString() + extension
	path := filepath.Join(assets, name)
	output, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", err
	}
	if _, err := output.Write(data); err != nil {
		_ = output.Close()
		_ = os.Remove(path)
		return "", "", err
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		_ = os.Remove(path)
		return "", "", err
	}
	if err := output.Close(); err != nil {
		_ = os.Remove(path)
		return "", "", err
	}
	return name, path, nil
}

func brandingImageExtension(data []byte, filename string) (string, error) {
	ext := strings.ToLower(filepath.Ext(filename))
	if !validImageExtension(ext) {
		return "", errors.New("upload must be SVG, PNG, ICO, WebP, or JPEG")
	}
	if err := config.ValidateBrandingAsset("asset"+ext, data); err != nil {
		return "", errors.New("image content does not match its file type")
	}
	return ext, nil
}

func formImageValueValid(dataDir, value string) bool {
	if value == "" {
		return true
	}
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		return config.IsValidBrandingImageValue(value)
	}
	if strings.HasPrefix(value, "data:") {
		return config.IsValidBrandingImageValue(value)
	}
	if filepath.Base(value) != value || strings.ContainsAny(value, `/\\`) || dataDir == "" || !validImageExtension(filepath.Ext(value)) {
		return false
	}
	path := filepath.Join(dataDir, "assets", value)
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBrandingImageBytes {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	_, err = brandingImageExtension(data, value)
	return err == nil
}

func validBrandingForm(data adminBrandingData) bool {
	if strings.TrimSpace(data.Title) == "" || len(data.Title) > 120 || len(data.Tagline) > 4096 || len(data.Description) > 4096 || len(data.Author) > 4096 || len(data.TwitterHandle) > 255 || len(data.TitleSeparator) > 8 {
		return false
	}
	if data.Theme != "dark" && data.Theme != "light" && data.Theme != "auto" || (data.Accent != "" && !validAccent(data.Accent)) {
		return false
	}
	if data.OpenGraphType != "website" && data.OpenGraphType != "article" || data.TwitterCard != "summary" && data.TwitterCard != "summary_large_image" {
		return false
	}
	if data.Canonical != "" {
		if !strings.HasPrefix(strings.ToLower(data.Canonical), "https://") || len(data.Canonical) > 2048 {
			return false
		}
	}
	return true
}

func splitKeywords(value string) []string {
	var result []string
	for _, keyword := range strings.Split(value, ",") {
		keyword = strings.TrimSpace(keyword)
		if keyword != "" {
			result = append(result, keyword)
		}
	}
	return result
}

func (h *Handler) renderBrandingError(w http.ResponseWriter, r *http.Request, status int, message string, data adminBrandingData) {
	if h.templates == nil {
		http.Error(w, message, status)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_branding.page_title"), data)
	page.Error = message
	if err := h.templates.Render(w, status, "adminbranding", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}
