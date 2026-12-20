package handler

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

func TestBrandingVariantsCoverLocalDataURIAndRemoteFailure(t *testing.T) {
	imageData := image.NewRGBA(image.Rect(0, 0, 30, 15))
	imageData.Set(15, 7, color.RGBA{B: 255, A: 255})
	var pngData bytes.Buffer
	if err := png.Encode(&pngData, imageData); err != nil {
		t.Fatal(err)
	}
	dataDir, cacheDir := t.TempDir(), t.TempDir()
	assets := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assets, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "logo.png"), pngData.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	h := &Handler{brandingDataDir: dataDir, brandingCacheDir: cacheDir}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	local := h.brandingVariantURL(request, "logo.png", "test-local-50", 50, 0, false)
	uri := "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngData.Bytes())
	dataURI := h.brandingVariantURL(request, uri, "test-data-50", 50, 0, false)
	remote := h.brandingVariantURL(request, "https://127.0.0.1/logo.png", "test-remote-50", 50, 0, false)
	for label, path := range map[string]string{"local": local, "data URI": dataURI, "remote fallback": remote} {
		if !strings.HasPrefix(path, "/branding-cache/") {
			t.Errorf("%s variant = %q", label, path)
			continue
		}
		file := filepath.Join(cacheDir, "branding-images", filepath.Base(path))
		f, err := os.Open(file)
		if err != nil {
			t.Errorf("open %s derivative: %v", label, err)
			continue
		}
		decoded, _, err := image.Decode(f)
		_ = f.Close()
		if err != nil {
			t.Errorf("decode %s derivative: %v", label, err)
			continue
		}
		if got := decoded.Bounds().Dx(); got != 50 {
			t.Errorf("%s derivative width = %d", label, got)
		}
	}
}

func TestPublicPagesRenderConfiguredBrandingAndSEO(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.Branding.Title = "Example DNS"
	ts.handler.config.Server.Branding.Tagline = config.LocalizedText{
		IsMap: true, Translations: map[string]string{"en": "Fast DNS", "de": "Schnelles DNS"},
	}
	ts.handler.config.Server.Branding.Description = config.LocalizedText{Text: "Public DNS for everyone"}
	ts.handler.config.Server.Branding.Logo = "logo.svg"
	ts.handler.config.Server.SEO.Keywords = []string{"dns", "hosting"}
	ts.handler.config.Server.SEO.Author = "Example Team"
	ts.handler.config.Server.SEO.Canonical = "https://canonical.example/base"
	ts.handler.config.Server.SEO.MetaTags = map[string]string{"application-name": "Example", "robots": "index"}
	ts.handler.config.Server.SEO.Verification.Google = "google-proof"
	ts.handler.config.Server.SEO.Verification.Custom = []config.MetaTag{{Name: "service-verification", Content: "custom-proof"}}
	req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Language", "de")
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("GET about status=%d body=%s", response.Code, response.Body.String())
	}
	for _, want := range []string{
		"<title>Example DNS - Schnelles DNS</title>",
		`<meta name="description" content="Public DNS for everyone">`,
		`<meta name="keywords" content="dns, hosting">`,
		`<meta name="author" content="Example Team">`,
		`<meta name="robots" content="index, follow">`,
		`<link rel="canonical" href="https://canonical.example/base/server/about">`,
		`<meta name="application-name" content="Example">`,
		`<meta name="google-site-verification" content="google-proof">`,
		`<meta name="service-verification" content="custom-proof">`,
		`<meta property="og:site_name" content="Example DNS">`,
		`<img class="site-brand-logo" src="/branding-assets/logo.svg" alt="Example DNS">`,
		`<link rel="icon" sizes="16x16" href="/static/icons/icon-16.png?v=`,
		`<link rel="icon" sizes="512x512" href="/static/icons/icon-512.png?v=`,
		`<link rel="apple-touch-icon" sizes="180x180" href="/static/icons/icon-180.png?v=`,
	} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("branded page is missing %q", want)
		}
	}
	if strings.Contains(response.Body.String(), `<meta name="robots" content="index">`) {
		t.Fatal("configured meta_tags must not override generated robots metadata")
	}
}

func TestCachedBrandingImageExpiresAfter24Hours(t *testing.T) {
	directory := t.TempDir()
	key := strings.Repeat("a", 64)
	path := filepath.Join(directory, key+".png")
	if err := os.WriteFile(path, []byte("cached"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name string
		age  time.Duration
		want bool
	}{
		{name: "within TTL", age: 23 * time.Hour, want: true},
		{name: "at TTL", age: 24 * time.Hour},
		{name: "older than TTL", age: 25 * time.Hour},
	} {
		t.Run(test.name, func(t *testing.T) {
			modTime := now.Add(-test.age)
			if err := os.Chtimes(path, modTime, modTime); err != nil {
				t.Fatal(err)
			}
			name, ok := cachedBrandingImage(directory, key, now)
			if ok != test.want || (ok && name != key+".png") {
				t.Fatalf("cachedBrandingImage = %q, %v; want cached=%v", name, ok, test.want)
			}
		})
	}
}
