package server

import (
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/redxt/src/config"
)

const maxBrandAssetSize = 256 << 10
const maxBrandCacheSize = 2 << 20

func seoHeaders(cfg *config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Robots-Tag", RobotsDirective(cfg, r.URL.Path))
		next.ServeHTTP(w, r)
	})
}

// RobotsDirective fails closed for routes that are not explicitly public.
func RobotsDirective(cfg *config.Config, requestPath string) string {
	if cfg != nil && cfg.Server.SEO.Noindex {
		return "noindex, nofollow"
	}
	switch requestPath {
	case "/", "/server/about", "/server/help", "/server/terms", "/server/privacy":
		return "index, follow"
	default:
		return "noindex, nofollow"
	}
}

func brandingAssetHandler(dataDir string) http.Handler {
	return brandingFileHandler(filepath.Join(dataDir, "assets"), maxBrandAssetSize)
}

func brandingCacheHandler(cacheDir string) http.Handler {
	return brandingFileHandler(filepath.Join(cacheDir, "branding-images"), maxBrandCacheSize)
}

func brandingFileHandler(directory string, maxSize int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if directory == "" || name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
			http.NotFound(w, r)
			return
		}
		directoryInfo, err := os.Stat(directory)
		if err != nil || !directoryInfo.IsDir() {
			http.NotFound(w, r)
			return
		}
		path := filepath.Join(directory, name)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxSize {
			http.NotFound(w, r)
			return
		}
		file, err := os.Open(path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer func() { _ = file.Close() }()
		mediaType := mime.TypeByExtension(filepath.Ext(name))
		if strings.EqualFold(filepath.Ext(name), ".svg") {
			mediaType = "image/svg+xml"
		}
		if mediaType == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", mediaType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "public, max-age=300")
		http.ServeContent(w, r, name, info.ModTime(), file)
	})
}
