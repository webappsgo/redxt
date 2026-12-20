package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/redxt/src/config"
)

func TestRobotsDirectiveFailsClosedAndHonorsNoindex(t *testing.T) {
	cfg := config.DefaultConfig()
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "/", want: "index, follow"},
		{path: "/server/about", want: "index, follow"},
		{path: "/api/v1/users", want: "noindex, nofollow"},
		{path: "/server/administration", want: "noindex, nofollow"},
	} {
		if got := RobotsDirective(cfg, test.path); got != test.want {
			t.Errorf("RobotsDirective(%q) = %q, want %q", test.path, got, test.want)
		}
	}
	cfg.Server.SEO.Noindex = true
	if got := RobotsDirective(cfg, "/"); got != "noindex, nofollow" {
		t.Fatalf("forced noindex directive = %q", got)
	}
}

func TestBrandingAssetHandlerServesOnlyBoundedRegularFiles(t *testing.T) {
	dataDir := t.TempDir()
	assets := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assets, 0o700); err != nil {
		t.Fatalf("Mkdir assets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(assets, "brand.svg"), []byte("<svg></svg>"), 0o600); err != nil {
		t.Fatalf("WriteFile image: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /branding-assets/{name}", brandingAssetHandler(dataDir))
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/branding-assets/brand.svg", nil))
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/svg+xml" || response.Header().Get("X-Content-Type-Options") != "nosniff" || response.Body.String() != "<svg></svg>" {
		t.Fatalf("asset response status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	missing := httptest.NewRecorder()
	mux.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/branding-assets/missing.svg", nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing asset status=%d, want 404", missing.Code)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "linked.svg"), []byte("<svg></svg>"), 0o600); err != nil {
		t.Fatalf("WriteFile outside asset: %v", err)
	}
	symlinkData := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(symlinkData, "assets")); err != nil {
		t.Skipf("directory symlinks are unavailable: %v", err)
	}
	linked := httptest.NewRecorder()
	symlinkMux := http.NewServeMux()
	symlinkMux.Handle("GET /branding-assets/{name}", brandingAssetHandler(symlinkData))
	symlinkMux.ServeHTTP(linked, httptest.NewRequest(http.MethodGet, "/branding-assets/linked.svg", nil))
	if linked.Code != http.StatusOK || linked.Body.String() != "<svg></svg>" {
		t.Fatalf("symlinked assets directory status=%d body=%q, want served asset", linked.Code, linked.Body.String())
	}
	linkedFile := filepath.Join(symlinkData, "assets", "file-link.svg")
	if err := os.Symlink(filepath.Join(outside, "linked.svg"), linkedFile); err != nil {
		t.Skipf("file symlinks are unavailable: %v", err)
	}
	fileResponse := httptest.NewRecorder()
	symlinkMux.ServeHTTP(fileResponse, httptest.NewRequest(http.MethodGet, "/branding-assets/file-link.svg", nil))
	if fileResponse.Code != http.StatusOK || fileResponse.Body.String() != "<svg></svg>" {
		t.Fatalf("symlinked asset file status=%d body=%q, want served asset", fileResponse.Code, fileResponse.Body.String())
	}
}

func TestSEOHeadersApplyOnEveryRequest(t *testing.T) {
	cfg := config.DefaultConfig()
	handler := seoHeaders(cfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/users", nil))
	if response.Code != http.StatusNoContent || response.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Fatalf("SEO header status=%d headers=%v", response.Code, response.Header())
	}
}
