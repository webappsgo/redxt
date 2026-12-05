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
	h := NewHandler(Options{Config: config.DefaultConfig(), AppCSS: []byte("body{}"), AdminCSS: []byte("--bg:")}).(*handler)
	asset := httptest.NewRecorder()
	h.ServeHTTP(asset, httptest.NewRequest("GET", "/static/css/app.css?v="+version.AssetStamp(), nil))
	if asset.Code != 200 || asset.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || asset.Body.String() != "body{}" {
		t.Fatalf("stamped asset response: status=%d headers=%v body=%q", asset.Code, asset.Header(), asset.Body.String())
	}
	stale := httptest.NewRecorder()
	h.ServeHTTP(stale, httptest.NewRequest("GET", "/static/css/app.css?v=old", nil))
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
	for _, want := range []string{"OFFLINE_VARIANT", "X-Offline-Variant", "/__offline/", "current-variant", "fetchNavigation", "error?.name === 'TimeoutError'"} {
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
	for _, want := range []string{"window.showToast = showToast", "window.dismissToast = dismissToast", "window.dismissAllToasts = dismissAllToasts", "data-toast-warning-duration", "form.dataset.confirmMessage", "data-confirm-dialog-accept", "form.requestSubmit()"} {
		if !strings.Contains(app.Body.String(), want) {
			t.Errorf("page script does not expose toast behavior %q", want)
		}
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
