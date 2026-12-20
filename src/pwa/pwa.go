// Package pwa serves the installable frontend assets and the versioned
// service worker required by AI.md PART 16.
package pwa

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"math"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
)

//go:embed assets/app.js
var appJS []byte

//go:embed assets/service-worker.js
var serviceWorker []byte

//go:embed assets/common.css
var commonCSS []byte

//go:embed assets/components.css
var componentsCSS []byte

// Options supplies existing frontend assets so they have a single
// implementation while the PWA handler owns their versioned URLs.
type Options struct {
	Config         *config.Config
	PublicCSS      []byte
	AdminCSS       []byte
	AdminJS        []byte
	MaintenanceCSS []byte
}

type handler struct {
	config   *config.Config
	assets   map[string]asset
	icons    map[string][]byte
	manifest []byte
	worker   []byte
	stamp    string
}

type asset struct {
	contentType string
	data        []byte
	stamp       string
}

// NewHandler creates a handler for /manifest.json, /sw.js, and /static/*.
func NewHandler(opts Options) http.Handler {
	h := &handler{
		config: opts.Config,
		stamp:  version.AssetStamp(),
		assets: map[string]asset{
			"/static/css/common.css":      {contentType: "text/css; charset=utf-8", data: commonCSS},
			"/static/css/components.css":  {contentType: "text/css; charset=utf-8", data: componentsCSS},
			"/static/css/public.css":      {contentType: "text/css; charset=utf-8", data: append([]byte(nil), opts.PublicCSS...)},
			"/static/css/admin.css":       {contentType: "text/css; charset=utf-8", data: append([]byte(nil), opts.AdminCSS...)},
			"/static/css/runtime.css":     {contentType: "text/css; charset=utf-8", data: renderRuntimeCSS(opts.Config), stamp: runtimeStamp(opts.Config)},
			"/static/css/maintenance.css": {contentType: "text/css; charset=utf-8", data: append([]byte(nil), opts.MaintenanceCSS...)},
			"/static/js/admin.js":         {contentType: "text/javascript; charset=utf-8", data: append(append([]byte(nil), appJS...), opts.AdminJS...)},
			"/static/js/app.js":           {contentType: "text/javascript; charset=utf-8", data: appJS},
		},
		icons: make(map[string][]byte),
	}
	for _, size := range []int{16, 32, 48, 72, 96, 128, 144, 152, 180, 192, 384, 512} {
		name := "icon-" + strconv.Itoa(size) + ".png"
		h.icons[name] = renderIcon(size)
	}
	h.icons["icon-maskable-192.png"] = renderIcon(192)
	h.icons["icon-maskable-512.png"] = renderIcon(512)
	h.icons["shortcut-preferences.png"] = renderIcon(96)
	h.manifest = h.renderManifest()
	h.worker = h.renderWorker()
	return h
}

func runtimeStamp(cfg *config.Config) string {
	stamp := version.AssetStamp()
	if cfg == nil {
		return stamp
	}
	return stamp + "-" + cfg.ToastRuntimeStamp()
}

func renderRuntimeCSS(cfg *config.Config) []byte {
	const defaultSuccess = "3s"
	const defaultWarning = "5s"
	if cfg == nil {
		return []byte("@layer tokens { :root { --toast-duration: " + defaultSuccess + "; --toast-duration-warning: " + defaultWarning + "; } }\n")
	}
	seconds := func(d config.Duration, fallback string) string {
		value := d.Duration().Seconds()
		if value < 0 {
			return fallback
		}
		return strconv.FormatFloat(value, 'f', -1, 64) + "s"
	}
	return []byte("@layer tokens { :root { --toast-duration: " + seconds(cfg.Server.Notifications.WebUI.Duration, defaultSuccess) + "; --toast-duration-warning: " + seconds(cfg.Server.Notifications.WebUI.WarningDuration, defaultWarning) + "; } }\n")
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case "/manifest.json":
		h.writeVersioned(w, r, "application/manifest+json; charset=utf-8", h.manifest, false)
	case "/sw.js":
		h.writeVersioned(w, r, "text/javascript; charset=utf-8", h.worker, false)
	default:
		key := path.Clean(r.URL.Path)
		if iconName := strings.TrimPrefix(key, "/static/icons/"); iconName != key {
			if data, ok := h.icons[iconName]; ok {
				h.writeVersioned(w, r, "image/png", data, true)
				return
			}
		}
		if value, ok := h.assets[key]; ok {
			if value.stamp != "" {
				h.writeVersionedAt(w, r, value.contentType, value.data, true, value.stamp)
				return
			}
			h.writeVersioned(w, r, value.contentType, value.data, true)
			return
		}
		http.NotFound(w, r)
	}
}

func (h *handler) writeVersioned(w http.ResponseWriter, r *http.Request, contentType string, body []byte, isAsset bool) {
	h.writeVersionedAt(w, r, contentType, body, isAsset, h.stamp)
}

func (h *handler) writeVersionedAt(w http.ResponseWriter, r *http.Request, contentType string, body []byte, isAsset bool, stamp string) {
	etag := `"` + stamp + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Type", contentType)
	if isAsset && r.URL.Query().Get("v") == stamp {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func etagMatches(header, etag string) bool {
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || candidate == etag || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}

func (h *handler) renderManifest() []byte {
	appName := h.config.Server.ApplicationName
	shortName := appName
	icons := make([]map[string]string, 0, 11)
	for _, size := range []int{72, 96, 128, 144, 152, 180, 192, 384, 512} {
		name := "icon-" + strconv.Itoa(size) + ".png"
		icons = append(icons, map[string]string{
			"src":   "/static/icons/" + name + "?v=" + h.stamp,
			"sizes": strconv.Itoa(size) + "x" + strconv.Itoa(size),
			"type":  "image/png",
		})
	}
	for _, size := range []int{192, 512} {
		name := "icon-maskable-" + strconv.Itoa(size) + ".png"
		icons = append(icons, map[string]string{
			"src":     "/static/icons/" + name + "?v=" + h.stamp,
			"sizes":   strconv.Itoa(size) + "x" + strconv.Itoa(size),
			"type":    "image/png",
			"purpose": "maskable",
		})
	}
	manifest := map[string]any{
		"name":             appName,
		"short_name":       shortName,
		"description":      h.config.Server.ApplicationTagline,
		"start_url":        "/?source=pwa",
		"scope":            "/",
		"display":          "standalone",
		"orientation":      "any",
		"background_color": "#282a36",
		"theme_color":      "#282a36",
		"categories":       []string{"utilities"},
		"icons":            icons,
		"shortcuts": []map[string]any{{
			"name":  "Preferences",
			"url":   "/server/preferences?source=shortcut",
			"icons": []map[string]string{{"src": "/static/icons/shortcut-preferences.png?v=" + h.stamp, "sizes": "96x96"}},
		}},
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return []byte("{}")
	}
	return encoded
}

func (h *handler) renderWorker() []byte {
	precache := []string{
		"/static/css/common.css?v=" + h.stamp,
		"/static/css/components.css?v=" + h.stamp,
		"/static/css/public.css?v=" + h.stamp,
		"/static/js/app.js?v=" + h.stamp,
		"/static/icons/icon-192.png?v=" + h.stamp,
		"/static/icons/icon-512.png?v=" + h.stamp,
	}
	encoded, _ := json.Marshal(precache)
	appName, _ := json.Marshal(h.config.Server.ApplicationName)
	result := bytes.ReplaceAll(serviceWorker, []byte("__ASSET_STAMP__"), []byte(h.stamp))
	result = bytes.ReplaceAll(result, []byte("__PRECACHE_ASSETS__"), encoded)
	result = bytes.ReplaceAll(result, []byte("__APP_NAME__"), appName)
	return result
}

var iconCache sync.Map

// DefaultIconPNG returns a copy of the embedded application icon at size.
func DefaultIconPNG(size int) []byte {
	if size < 16 || size > 512 {
		return nil
	}
	return append([]byte(nil), renderIcon(size)...)
}

func renderIcon(size int) []byte {
	if cached, ok := iconCache.Load(size); ok {
		return cached.([]byte)
	}
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	background := color.RGBA{R: 40, G: 42, B: 54, A: 255}
	cyan := color.RGBA{R: 139, G: 233, B: 253, A: 255}
	purple := color.RGBA{R: 189, G: 147, B: 249, A: 255}
	red := color.RGBA{R: 255, G: 85, B: 85, A: 255}
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			img.SetRGBA(x, y, background)
		}
	}
	drawLine(img, .5, .29, .30, .68, .035, cyan, size)
	drawLine(img, .5, .29, .70, .68, .035, purple, size)
	drawLine(img, .30, .68, .70, .68, .035, cyan, size)
	drawCircle(img, .5, .29, .10, cyan, size)
	drawCircle(img, .30, .68, .10, purple, size)
	drawCircle(img, .70, .68, .10, red, size)
	drawCircle(img, .5, .5, .055, background, size)
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, img); err != nil {
		return nil
	}
	data := buffer.Bytes()
	actual, _ := iconCache.LoadOrStore(size, data)
	return actual.([]byte)
}

func drawCircle(img *image.RGBA, x, y, radius float64, c color.RGBA, size int) {
	centerX, centerY := x*float64(size), y*float64(size)
	r := radius * float64(size)
	minX, maxX := max(0, int(centerX-r-1)), min(size-1, int(centerX+r+1))
	minY, maxY := max(0, int(centerY-r-1)), min(size-1, int(centerY+r+1))
	for py := minY; py <= maxY; py++ {
		for px := minX; px <= maxX; px++ {
			dx, dy := float64(px)-centerX, float64(py)-centerY
			if dx*dx+dy*dy <= r*r {
				img.SetRGBA(px, py, c)
			}
		}
	}
}

func drawLine(img *image.RGBA, x1, y1, x2, y2, thickness float64, c color.RGBA, size int) {
	ax, ay := x1*float64(size), y1*float64(size)
	bx, by := x2*float64(size), y2*float64(size)
	dx, dy := bx-ax, by-ay
	lengthSquared := dx*dx + dy*dy
	radius := thickness * float64(size)
	for py := max(0, int(min(ay, by)-radius-1)); py <= min(size-1, int(max(ay, by)+radius+1)); py++ {
		for px := max(0, int(min(ax, bx)-radius-1)); px <= min(size-1, int(max(ax, bx)+radius+1)); px++ {
			t := ((float64(px)-ax)*dx + (float64(py)-ay)*dy) / lengthSquared
			t = math.Max(0, math.Min(1, t))
			nearestX, nearestY := ax+t*dx, ay+t*dy
			if math.Hypot(float64(px)-nearestX, float64(py)-nearestY) <= radius {
				img.SetRGBA(px, py, c)
			}
		}
	}
}
