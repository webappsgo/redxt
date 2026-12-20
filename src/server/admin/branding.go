package admin

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

const maxBrandingImageBytes = 256 << 10
const maxBrandingAPIBody = 2 << 20

type apiBrandingPatch struct {
	Branding *struct {
		Title       *string          `json:"title"`
		Tagline     *json.RawMessage `json:"tagline"`
		Description *json.RawMessage `json:"description"`
		Favicon     *string          `json:"favicon"`
		Logo        *string          `json:"logo"`
	} `json:"branding"`
	SEO *struct {
		Keywords       *[]string          `json:"keywords"`
		Author         *string            `json:"author"`
		OGImage        *string            `json:"og_image"`
		TwitterHandle  *string            `json:"twitter_handle"`
		TitleSeparator *string            `json:"title_separator"`
		MetaTags       *map[string]string `json:"meta_tags"`
		Canonical      *string            `json:"canonical"`
		Noindex        *bool              `json:"noindex"`
		OpenGraph      *struct {
			Enabled  *bool   `json:"enabled"`
			Type     *string `json:"type"`
			SiteName *string `json:"site_name"`
		} `json:"opengraph"`
		Twitter *struct {
			Enabled *bool   `json:"enabled"`
			Card    *string `json:"card"`
			Creator *string `json:"creator"`
		} `json:"twitter"`
		Verification *struct {
			Google    *string           `json:"google"`
			Bing      *string           `json:"bing"`
			Yandex    *string           `json:"yandex"`
			Baidu     *string           `json:"baidu"`
			Pinterest *string           `json:"pinterest"`
			Facebook  *string           `json:"facebook"`
			Custom    *[]config.MetaTag `json:"custom"`
		} `json:"verification"`
	} `json:"seo"`
	Web *struct {
		UI *struct {
			Theme  *string `json:"theme"`
			Accent *string `json:"accent"`
		} `json:"ui"`
	} `json:"web"`
}

func (h *Handler) apiBranding(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		_ = apierror.SendOK(w, brandingAPIView(h.config))
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBrandingAPIBody))
	decoder.DisallowUnknownFields()
	var patch apiBrandingPatch
	if err := decoder.Decode(&patch); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if patch.Branding == nil && patch.SEO == nil && patch.Web == nil {
		sendBrandingValidationError(w)
		return
	}
	if !validateBrandingPatch(w, h.dataDir, &patch) {
		return
	}
	oldBranding, oldSEO, oldUI := h.config.Server.Branding, h.config.Server.SEO, h.config.Web.UI
	applyBrandingPatch(h.config, patch)
	if err := h.config.Save(); err != nil {
		h.config.Server.Branding, h.config.Server.SEO, h.config.Web.UI = oldBranding, oldSEO, oldUI
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditAPI(r.Context(), "admin.branding.update", auth.actor, map[string]any{"sections": brandingPatchSections(patch)}, true)
	_ = apierror.SendOK(w, brandingAPIView(h.config))
}

func brandingAPIView(cfg *config.Config) map[string]any {
	return map[string]any{
		"branding": map[string]any{
			"title": cfg.Server.Branding.Title, "tagline": localizedTextValue(cfg.Server.Branding.Tagline),
			"description": localizedTextValue(cfg.Server.Branding.Description), "favicon": cfg.Server.Branding.Favicon,
			"logo": cfg.Server.Branding.Logo,
		},
		"seo": cfg.Server.SEO,
		"web": map[string]any{"ui": cfg.Web.UI},
	}
}

func localizedTextValue(value config.LocalizedText) any {
	if value.IsMap {
		return value.Translations
	}
	return value.Text
}

func validateBrandingPatch(w http.ResponseWriter, dataDir string, patch *apiBrandingPatch) bool {
	invalid := func() bool {
		sendBrandingValidationError(w)
		return false
	}
	if patch.Branding != nil {
		b := patch.Branding
		if b.Title != nil && (strings.TrimSpace(*b.Title) == "" || len(*b.Title) > 120) {
			return invalid()
		}
		for _, raw := range []*json.RawMessage{b.Tagline, b.Description} {
			if raw == nil {
				continue
			}
			if _, ok := decodeLocalizedText(*raw); !ok {
				return invalid()
			}
		}
		for _, value := range []*string{b.Favicon, b.Logo} {
			if value != nil && !validateBrandingImageValue(dataDir, *value, w) {
				return false
			}
		}
	}
	if patch.SEO != nil {
		s := patch.SEO
		if s.OGImage != nil && !validateBrandingImageValue(dataDir, *s.OGImage, w) {
			return false
		}
		if s.Canonical != nil && *s.Canonical != "" {
			u, err := url.Parse(*s.Canonical)
			if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return invalid()
			}
		}
		if s.TitleSeparator != nil && len(*s.TitleSeparator) > 8 {
			return invalid()
		}
		if s.MetaTags != nil {
			if len(*s.MetaTags) > 20 {
				return invalid()
			}
			for name, value := range *s.MetaTags {
				if !validMetaTagName(name) || len(value) > 4096 || isGeneratedMetaTag(name) {
					return invalid()
				}
			}
		}
		if s.OpenGraph != nil && s.OpenGraph.Type != nil && *s.OpenGraph.Type != "website" && *s.OpenGraph.Type != "article" {
			return invalid()
		}
		if s.Twitter != nil && s.Twitter.Card != nil && *s.Twitter.Card != "summary" && *s.Twitter.Card != "summary_large_image" {
			return invalid()
		}
	}
	if patch.Web != nil && patch.Web.UI != nil {
		if patch.Web.UI.Theme != nil && *patch.Web.UI.Theme != "dark" && *patch.Web.UI.Theme != "light" && *patch.Web.UI.Theme != "auto" {
			return invalid()
		}
		if patch.Web.UI.Accent != nil && *patch.Web.UI.Accent != "" && !validAccent(*patch.Web.UI.Accent) {
			return invalid()
		}
	}
	return true
}

func decodeLocalizedText(raw json.RawMessage) (config.LocalizedText, bool) {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return config.LocalizedText{Text: text}, len(text) <= 4096
	}
	var translations map[string]string
	if json.Unmarshal(raw, &translations) != nil || len(translations) == 0 {
		return config.LocalizedText{}, false
	}
	for language, value := range translations {
		if !i18n.IsSupported(language) || len(value) > 4096 {
			return config.LocalizedText{}, false
		}
	}
	return config.LocalizedText{IsMap: true, Translations: translations}, true
}

func validateBrandingImageValue(dataDir, value string, w http.ResponseWriter) bool {
	if value == "" {
		return true
	}
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		if config.IsValidBrandingImageValue(value) {
			return true
		}
		sendBrandingValidationError(w)
		return false
	}
	if strings.HasPrefix(value, "data:") {
		_, tooLarge, valid := decodeBrandingDataURI(value)
		if tooLarge {
			_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
			return false
		}
		if valid && config.IsValidBrandingImageValue(value) {
			return true
		}
		sendBrandingValidationError(w)
		return false
	}
	if filepath.Base(value) != value || strings.ContainsAny(value, `/\\`) || dataDir == "" {
		sendBrandingValidationError(w)
		return false
	}
	path := filepath.Join(dataDir, "assets", value)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBrandingImageBytes || !validImageExtension(filepath.Ext(value)) {
		sendBrandingValidationError(w)
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		sendBrandingValidationError(w)
		return false
	}
	if _, err := brandingImageExtension(data, value); err != nil {
		sendBrandingValidationError(w)
		return false
	}
	return true
}

func sendBrandingValidationError(w http.ResponseWriter) {
	_ = apierror.SendError(w, &apierror.Error{
		Code: apierror.CodeValidationFailed, Message: apierror.DefaultMessage(apierror.CodeValidationFailed),
		HTTPStatusCode: http.StatusUnprocessableEntity,
	})
}

func decodeBrandingDataURI(value string) ([]byte, bool, bool) {
	meta, encoded, ok := strings.Cut(strings.TrimPrefix(value, "data:"), ",")
	if !ok {
		return nil, false, false
	}
	base64Encoded := strings.HasSuffix(strings.ToLower(meta), ";base64")
	if base64Encoded {
		meta = meta[:len(meta)-len(";base64")]
	}
	mediaType, _, err := mime.ParseMediaType(meta)
	if err != nil || !isAllowedImageType(mediaType) {
		return nil, false, false
	}
	var data []byte
	if !base64Encoded {
		decoded, err := url.PathUnescape(encoded)
		if err != nil {
			return nil, false, false
		}
		data = []byte(decoded)
	} else {
		data, err = base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, false, false
		}
	}
	if len(data) > maxBrandingImageBytes {
		return nil, true, true
	}
	return data, false, len(data) > 0
}

func validImageExtension(extension string) bool {
	switch strings.ToLower(extension) {
	case ".svg", ".png", ".ico", ".webp", ".jpg":
		return true
	default:
		return false
	}
}

func isAllowedImageType(mediaType string) bool {
	switch strings.ToLower(mediaType) {
	case "image/png", "image/jpeg", "image/webp", "image/x-icon", "image/svg+xml":
		return true
	default:
		return false
	}
}

func validMetaTagName(name string) bool {
	if name == "" {
		return false
	}
	for _, char := range name {
		if !validMetaTagChar(char) {
			return false
		}
	}
	return true
}

func validMetaTagChar(char rune) bool {
	return char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || strings.ContainsRune(":_.-", char)
}

func isGeneratedMetaTag(name string) bool {
	switch name {
	case "description", "keywords", "author", "robots", "viewport":
		return true
	default:
		return false
	}
}

func validAccent(value string) bool {
	if len(value) != 7 || value[0] != '#' {
		return false
	}
	for _, char := range value[1:] {
		if !validHexChar(char) {
			return false
		}
	}
	return true
}

func validHexChar(char rune) bool {
	return char >= '0' && char <= '9' || char >= 'a' && char <= 'f' || char >= 'A' && char <= 'F'
}

func applyBrandingPatch(cfg *config.Config, patch apiBrandingPatch) {
	if b := patch.Branding; b != nil {
		if b.Title != nil {
			cfg.Server.Branding.Title = strings.TrimSpace(*b.Title)
		}
		if b.Tagline != nil {
			cfg.Server.Branding.Tagline, _ = decodeLocalizedText(*b.Tagline)
		}
		if b.Description != nil {
			cfg.Server.Branding.Description, _ = decodeLocalizedText(*b.Description)
		}
		if b.Favicon != nil {
			cfg.Server.Branding.Favicon = *b.Favicon
		}
		if b.Logo != nil {
			cfg.Server.Branding.Logo = *b.Logo
		}
	}
	if s := patch.SEO; s != nil {
		seo := &cfg.Server.SEO
		if s.Keywords != nil {
			seo.Keywords = *s.Keywords
		}
		if s.Author != nil {
			seo.Author = *s.Author
		}
		if s.OGImage != nil {
			seo.OGImage = *s.OGImage
		}
		if s.TwitterHandle != nil {
			seo.TwitterHandle = *s.TwitterHandle
		}
		if s.TitleSeparator != nil {
			seo.TitleSeparator = *s.TitleSeparator
		}
		if s.MetaTags != nil {
			seo.MetaTags = *s.MetaTags
		}
		if s.Canonical != nil {
			seo.Canonical = *s.Canonical
		}
		if s.Noindex != nil {
			seo.Noindex = *s.Noindex
		}
		if s.OpenGraph != nil {
			if s.OpenGraph.Enabled != nil {
				seo.OpenGraph.Enabled = *s.OpenGraph.Enabled
			}
			if s.OpenGraph.Type != nil {
				seo.OpenGraph.Type = *s.OpenGraph.Type
			}
			if s.OpenGraph.SiteName != nil {
				seo.OpenGraph.SiteName = *s.OpenGraph.SiteName
			}
		}
		if s.Twitter != nil {
			if s.Twitter.Enabled != nil {
				seo.Twitter.Enabled = *s.Twitter.Enabled
			}
			if s.Twitter.Card != nil {
				seo.Twitter.Card = *s.Twitter.Card
			}
			if s.Twitter.Creator != nil {
				seo.Twitter.Creator = *s.Twitter.Creator
			}
		}
		if s.Verification != nil {
			if s.Verification.Google != nil {
				seo.Verification.Google = *s.Verification.Google
			}
			if s.Verification.Bing != nil {
				seo.Verification.Bing = *s.Verification.Bing
			}
			if s.Verification.Yandex != nil {
				seo.Verification.Yandex = *s.Verification.Yandex
			}
			if s.Verification.Baidu != nil {
				seo.Verification.Baidu = *s.Verification.Baidu
			}
			if s.Verification.Pinterest != nil {
				seo.Verification.Pinterest = *s.Verification.Pinterest
			}
			if s.Verification.Facebook != nil {
				seo.Verification.Facebook = *s.Verification.Facebook
			}
			if s.Verification.Custom != nil {
				seo.Verification.Custom = *s.Verification.Custom
			}
		}
	}
	if patch.Web != nil && patch.Web.UI != nil {
		if patch.Web.UI.Theme != nil {
			cfg.Web.UI.Theme = *patch.Web.UI.Theme
		}
		if patch.Web.UI.Accent != nil {
			cfg.Web.UI.Accent = *patch.Web.UI.Accent
		}
	}
}

func brandingPatchSections(patch apiBrandingPatch) []string {
	var sections []string
	if patch.Branding != nil {
		sections = append(sections, "branding")
	}
	if patch.SEO != nil {
		sections = append(sections, "seo")
	}
	if patch.Web != nil {
		sections = append(sections, "web")
	}
	return sections
}
