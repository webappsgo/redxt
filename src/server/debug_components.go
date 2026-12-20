package server

import (
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/template"
)

type componentGalleryVariant struct {
	Theme     string
	Direction string
}

type componentGalleryData struct {
	Variants []componentGalleryVariant
}

// NewComponentGalleryHandler renders the shared component state gallery for
// the debug-only route. Every request requires the operator bearer token.
func NewComponentGalleryHandler(cfg *config.Config, pages *template.Set) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil || pages == nil || cfg.Server.Token == "" {
			http.Error(w, "Component gallery is unavailable", http.StatusServiceUnavailable)
			return
		}
		fields := strings.Fields(r.Header.Get("Authorization"))
		if len(fields) != 2 || fields[0] != "Bearer" || !security.VerifyTokenHash(fields[1], security.HashToken(cfg.Server.Token)) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="redxt debug"`)
			http.Error(w, "Operator authorization required", http.StatusUnauthorized)
			return
		}
		language := cfg.Server.I18n.DefaultLanguage
		if language == "" {
			language = i18n.DefaultLanguage
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		brandTitle := strings.TrimSpace(cfg.Server.Branding.Title)
		if brandTitle == "" {
			brandTitle = cfg.Server.ApplicationName
		}
		page := template.Page{
			Title:           "Component gallery",
			AppName:         cfg.Server.ApplicationName,
			BrandTitle:      brandTitle,
			Language:        language,
			Theme:           "dark",
			RequestPath:     "/debug/components",
			ToastRuntimeURL: "/static/css/runtime.css?v=" + version.AssetStamp() + "-" + cfg.ToastRuntimeStamp(),
			Data: componentGalleryData{Variants: []componentGalleryVariant{
				{Theme: "dark", Direction: "ltr"},
				{Theme: "dark", Direction: "rtl"},
				{Theme: "light", Direction: "ltr"},
				{Theme: "light", Direction: "rtl"},
			}},
		}
		if err := pages.Render(w, http.StatusOK, "gallery", page); err != nil {
			http.Error(w, "Component gallery could not be rendered", http.StatusInternalServerError)
		}
	})
}
