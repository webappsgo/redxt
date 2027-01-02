package pwa

import (
	"encoding/json"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
)

func TestHandlerServesStampedAssetsAndUncachedWorker(t *testing.T) {
	h := NewHandler(Options{Config: config.DefaultConfig(), PublicCSS: []byte("body{}"), AdminCSS: []byte("--bg:"), AdminJS: []byte("admin-only-handler()")}).(*handler)
	asset := httptest.NewRecorder()
	h.ServeHTTP(asset, httptest.NewRequest("GET", "/static/css/public.css?v="+version.AssetStamp(), nil))
	if asset.Code != 200 || asset.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || asset.Body.String() != "body{}" {
		t.Fatalf("stamped asset response: status=%d headers=%v body=%q", asset.Code, asset.Header(), asset.Body.String())
	}
	stale := httptest.NewRecorder()
	h.ServeHTTP(stale, httptest.NewRequest("GET", "/static/css/public.css?v=old", nil))
	if stale.Header().Get("Cache-Control") != "no-cache" || stale.Header().Get("ETag") == "" {
		t.Fatalf("stale asset headers: %v", stale.Header())
	}
	admin := httptest.NewRecorder()
	h.ServeHTTP(admin, httptest.NewRequest("GET", "/static/css/admin.css?v="+version.AssetStamp(), nil))
	if admin.Code != http.StatusOK || !strings.Contains(admin.Body.String(), "--bg:") {
		t.Fatalf("versioned admin stylesheet = %d %q", admin.Code, admin.Body.String())
	}
	worker := httptest.NewRecorder()
	h.ServeHTTP(worker, httptest.NewRequest("GET", "/sw.js", nil))
	if worker.Header().Get("Cache-Control") != "no-cache" || worker.Header().Get("ETag") == "" || strings.Contains(worker.Body.String(), "__ASSET_STAMP__") {
		t.Fatalf("worker response not versioned safely: headers=%v", worker.Header())
	}
	if !strings.Contains(worker.Body.String(), "/static/css/public.css?v="+version.AssetStamp()) {
		t.Fatal("worker precache does not reference the stamped public stylesheet")
	}
	for _, want := range []string{
		`const APP_NAME = "redxt"`,
		"`${APP_NAME}-cache-${CACHE_VERSION}`",
		"`${APP_NAME}-offline-strings`",
	} {
		if !strings.Contains(worker.Body.String(), want) {
			t.Errorf("worker does not use the configured cache prefix: missing %q", want)
		}
	}
	for _, want := range []string{"OFFLINE_VARIANT", "DISABLE_OFFLINE", "OFFLINE_DISABLED", "pendingFetches", "X-Offline-Variant", "/__offline/", "current-variant", "fetchNavigation", "error?.name === 'TimeoutError'"} {
		if !strings.Contains(worker.Body.String(), want) {
			t.Errorf("worker does not implement offline variant handling: missing %q", want)
		}
	}
	if strings.Contains(worker.Body.String(), "ignoreVary") {
		t.Error("worker must not use ignoreVary for offline page lookup")
	}
	app := httptest.NewRecorder()
	h.ServeHTTP(app, httptest.NewRequest("GET", "/static/js/app.js?v="+version.AssetStamp(), nil))
	if app.Code != http.StatusOK || !strings.Contains(app.Body.String(), "OFFLINE_VARIANT") || !strings.Contains(app.Body.String(), "offline-variant") {
		t.Fatalf("page script does not post the rendered offline variant: status=%d", app.Code)
	}
	for _, want := range []string{
		"function workerRequired()",
		"if (!isInstalledApp() && !workerRequired())",
		"updateViaCache: 'none'",
		"document.visibilityState === 'visible'",
		"window.addEventListener('online', checkForUpdate)",
		"async function removeServiceWorkers()",
		"function disableWorker(worker)",
		"type: 'DISABLE_OFFLINE'",
		"name.startsWith(prefix)",
	} {
		if !strings.Contains(app.Body.String(), want) {
			t.Errorf("page script does not implement installed-app worker policy: missing %q", want)
		}
	}
	for _, want := range []string{"window.showToast = showToast", "window.dismissToast = dismissToast", "window.dismissAllToasts = dismissAllToasts", "data-toast-warning-duration", "form.dataset.confirmMessage", "data-confirm-dialog-accept", "form.requestSubmit()", "dataset.loadingDefault"} {
		if !strings.Contains(app.Body.String(), want) {
			t.Errorf("page script does not expose toast behavior %q", want)
		}
	}
	adminApp := httptest.NewRecorder()
	h.ServeHTTP(adminApp, httptest.NewRequest("GET", "/static/js/admin.js?v="+version.AssetStamp(), nil))
	if adminApp.Code != http.StatusOK || !strings.Contains(adminApp.Body.String(), "OFFLINE_VARIANT") || !strings.Contains(adminApp.Body.String(), "admin-only-handler()") {
		t.Fatalf("combined admin script response = %d %q", adminApp.Code, adminApp.Body.String())
	}
}

func TestWorkerAndPageCachesUseConfiguredApplicationName(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.ApplicationName = `Example "App"`
	h := NewHandler(Options{Config: cfg}).(*handler)
	worker := httptest.NewRecorder()
	h.ServeHTTP(worker, httptest.NewRequest(http.MethodGet, "/sw.js", nil))
	if !strings.Contains(worker.Body.String(), `const APP_NAME = "Example \"App\""`) || strings.Contains(worker.Body.String(), "__APP_NAME__") {
		t.Fatalf("worker app name was not safely rendered: %q", worker.Body.String()[:min(180, worker.Body.Len())])
	}
	app := httptest.NewRecorder()
	h.ServeHTTP(app, httptest.NewRequest(http.MethodGet, "/static/js/app.js", nil))
	if !strings.Contains(app.Body.String(), `meta[name="application-name"]`) || !strings.Contains(app.Body.String(), "`${appName}-offline-strings`") {
		t.Fatal("page script does not use the application name for its cache namespace")
	}
}

func TestSharedLayoutPrimitivesMatchFrontendContract(t *testing.T) {
	h := NewHandler(Options{Config: config.DefaultConfig()}).(*handler)
	asset := httptest.NewRecorder()
	h.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, "/static/css/components.css", nil))
	if asset.Code != http.StatusOK {
		t.Fatalf("component stylesheet status = %d", asset.Code)
	}

	css := asset.Body.String()
	for _, rule := range []string{
		".container-sm { max-width: var(--container-sm); }",
		".container-md { max-width: var(--container-md); }",
		".container-lg { max-width: var(--container-lg); }",
		".page-header { display: grid; gap: var(--space-2); margin-block: var(--space-6) var(--space-4); }",
		".page-title { margin: 0; }",
		".page-lead { margin: 0; max-width: 70ch; color: var(--color-muted); }",
		".hub-list { display: grid; gap: var(--space-3); margin: 0; padding: 0; list-style: none; }",
		".hub-link:hover { border-color: var(--color-border-hover); }",
		".hub-title { font-weight: 600; }",
		".hub-desc { color: var(--color-muted); }",
	} {
		if strings.Count(css, rule) != 1 {
			t.Errorf("shared layout rule must appear exactly once: %q (count %d)", rule, strings.Count(css, rule))
		}
	}
}

func TestFooterOverlayRowsStaySingleLineAndWrapTheirAddress(t *testing.T) {
	h := NewHandler(Options{Config: config.DefaultConfig()}).(*handler)
	asset := httptest.NewRecorder()
	h.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, "/static/css/components.css", nil))
	if asset.Code != http.StatusOK {
		t.Fatalf("component stylesheet status = %d", asset.Code)
	}

	css := asset.Body.String()
	for _, rule := range []string{
		".site-footer .footer-onion,\n.site-footer .footer-i2p {\n  display: flex;\n  flex-wrap: nowrap;",
		".site-footer .footer-onion code, .site-footer .footer-i2p code { min-width: 0; overflow-wrap: anywhere; white-space: normal; }",
	} {
		if !strings.Contains(css, rule) {
			t.Errorf("footer overlay layout is missing required CSS rule %q", rule)
		}
	}
	if strings.Contains(css, ".footer-onion, .footer-i2p { overflow-x: auto; overflow-wrap: normal; white-space: nowrap; }") {
		t.Fatal("footer address rows must not scroll as a unit")
	}
}

func TestAutomaticThemeUsesLiveSystemColorScheme(t *testing.T) {
	h := NewHandler(Options{Config: config.DefaultConfig()}).(*handler)
	asset := httptest.NewRecorder()
	h.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, "/static/css/common.css", nil))
	if asset.Code != http.StatusOK {
		t.Fatalf("common stylesheet status = %d", asset.Code)
	}

	css := asset.Body.String()
	for _, rule := range []string{
		"@media (prefers-color-scheme: light)",
		":root:not([data-theme]) {\n      color-scheme: light;",
		"--color-bg: #ffffff;",
		"--color-text: #1f2328;",
		"--color-primary: #0969da;",
	} {
		if !strings.Contains(css, rule) {
			t.Errorf("automatic light theme is missing CSS rule %q", rule)
		}
	}
}

func TestAppScriptImplementsSingleSubmitRecovery(t *testing.T) {
	h := NewHandler(Options{Config: config.DefaultConfig()})
	asset := httptest.NewRecorder()
	h.ServeHTTP(asset, httptest.NewRequest("GET", "/static/js/app.js?v="+version.AssetStamp(), nil))
	if asset.Code != http.StatusOK {
		t.Fatalf("app script status = %d", asset.Code)
	}
	for _, want := range []string{
		"document.addEventListener('submit', event =>",
		"form.dataset.submitting",
		"button.setAttribute('aria-busy', 'true')",
		"button.style.setProperty('--btn-hold-width'",
		"button.style.removeProperty('--btn-hold-width')",
		"inputStates.set(button, button.value)",
		"['submiterror', 'submitcomplete']",
		"if (event.persisted)",
	} {
		if !strings.Contains(asset.Body.String(), want) {
			t.Errorf("app script does not implement single-submit behavior: missing %q", want)
		}
	}
	if strings.Contains(asset.Body.String(), "button.removeAttribute('name')") || strings.Contains(asset.Body.String(), "submit-loading-indicator") {
		t.Fatal("submit progress rewrites submitted input data instead of preserving the input value")
	}
	components := httptest.NewRecorder()
	h.ServeHTTP(components, httptest.NewRequest("GET", "/static/css/components.css?v="+version.AssetStamp(), nil))
	if !strings.Contains(components.Body.String(), `.btn[aria-busy="true"] { pointer-events: none; min-width: var(--btn-hold-width, auto); }`) {
		t.Fatal("component stylesheet does not hold busy button width through --btn-hold-width")
	}
}

func TestRuntimeStylesheetUsesConfiguredToastDurations(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Notifications.WebUI.Duration = config.Duration(7 * time.Second)
	cfg.Server.Notifications.WebUI.WarningDuration = config.Duration(11 * time.Second)
	h := NewHandler(Options{Config: cfg}).(*handler)
	asset := httptest.NewRecorder()
	stamp := version.AssetStamp() + "-" + cfg.ToastRuntimeStamp()
	h.ServeHTTP(asset, httptest.NewRequest("GET", "/static/css/runtime.css?v="+stamp, nil))
	if asset.Code != http.StatusOK {
		t.Fatalf("runtime stylesheet status = %d", asset.Code)
	}
	if asset.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("runtime stylesheet cache policy = %q", asset.Header().Get("Cache-Control"))
	}
	for _, want := range []string{"--toast-duration: 7s", "--toast-duration-warning: 11s"} {
		if !strings.Contains(asset.Body.String(), want) {
			t.Errorf("runtime stylesheet %q does not contain %q", asset.Body.String(), want)
		}
	}
}

func TestToastRuntimeStampChangesWithConfiguration(t *testing.T) {
	cfg := config.DefaultConfig()
	initial := cfg.ToastRuntimeStamp()
	cfg.Server.Notifications.WebUI.Position = "bottom-left"
	if changed := cfg.ToastRuntimeStamp(); changed == initial {
		t.Fatal("toast runtime stamp did not change when the position changed")
	}
}

func TestManifestContainsMaskableIcons(t *testing.T) {
	h := NewHandler(Options{Config: config.DefaultConfig()}).(*handler)
	var manifest struct {
		Icons []struct {
			Purpose string `json:"purpose"`
			Sizes   string `json:"sizes"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(h.manifest, &manifest); err != nil {
		t.Fatal(err)
	}
	maskable := 0
	for _, icon := range manifest.Icons {
		if strings.Contains(icon.Purpose, "maskable") {
			maskable++
			if icon.Sizes != "192x192" && icon.Sizes != "512x512" {
				t.Errorf("unexpected maskable size %q", icon.Sizes)
			}
		}
	}
	if maskable != 2 {
		t.Fatalf("manifest has %d maskable icons, want 2", maskable)
	}
	image, err := png.Decode(strings.NewReader(string(h.icons["icon-maskable-192.png"])))
	if err != nil {
		t.Fatal(err)
	}
	if image.Bounds().Dx() != 192 || image.Bounds().Dy() != 192 {
		t.Fatalf("maskable icon bounds %v", image.Bounds())
	}
}
