package admin

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

func TestAdminBrandingAPIReadsAndPartiallyUpdatesSettings(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	h.config.Server.Token = operatorToken
	h.dataDir = t.TempDir()
	h.cacheDir = t.TempDir()
	assetDir := filepath.Join(h.dataDir, "assets")
	if err := os.Mkdir(assetDir, 0o700); err != nil {
		t.Fatalf("Mkdir assets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "logo.svg"), []byte("<svg/>"), 0o600); err != nil {
		t.Fatalf("write asset: %v", err)
	}
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/branding"
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, base, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+operatorToken)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}

	read := request(http.MethodGet, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"branding"`) || strings.Contains(read.Body.String(), `"web"`) {
		t.Fatalf("GET branding status=%d body=%s", read.Code, read.Body.String())
	}
	updated := request(http.MethodPatch, `{"branding":{"title":"Example DNS","tagline":{"en":"Fast DNS","de":"Schnelles DNS"},"logo":"logo.svg","theme":"light","accent":"#123ABC"},"seo":{"noindex":true,"meta_tags":{"application-name":"Example"}}}`)
	if updated.Code != http.StatusOK {
		t.Fatalf("PATCH branding status=%d body=%s", updated.Code, updated.Body.String())
	}
	if h.config.Server.Branding.Title != "Example DNS" || h.config.Server.Branding.Tagline.Resolve("de", "en") != "Schnelles DNS" || h.config.Server.Branding.Logo != "logo.svg" || !h.config.Server.SEO.Noindex || h.config.Web.UI.Theme != "light" || h.config.Web.UI.Accent != "#123ABC" {
		t.Fatalf("branding patch was not applied: branding=%+v seo=%+v ui=%+v", h.config.Server.Branding, h.config.Server.SEO, h.config.Web.UI)
	}
	var response struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &response); err != nil || !response.OK || response.Data["branding"] == nil {
		t.Fatalf("PATCH response envelope = %s (error %v)", updated.Body.String(), err)
	}
	persisted, err := os.ReadFile(h.config.Path())
	if err != nil || !strings.Contains(string(persisted), "tagline:") || !strings.Contains(string(persisted), "en: Fast DNS") || strings.Contains(string(persisted), "translations:") {
		t.Fatalf("localized branding was not persisted in its YAML shape: %s (error %v)", persisted, err)
	}
}

func TestAdminBrandingAPIRejectsUnknownInvalidAndOversizedImageValues(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	h.config.Server.Token = operatorToken
	h.dataDir = t.TempDir()
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/branding"
	request := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, base, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+operatorToken)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	for _, test := range []struct {
		name string
		body string
		code int
	}{
		{name: "unknown key", body: `{"branding":{"unknown":"x"}}`, code: http.StatusBadRequest},
		{name: "invalid theme", body: `{"branding":{"theme":"sepia"}}`, code: http.StatusUnprocessableEntity},
		{name: "unsafe image path", body: `{"branding":{"logo":"../secret.svg"}}`, code: http.StatusUnprocessableEntity},
		{name: "unsupported image type", body: `{"branding":{"favicon":"data:text/html;base64,PHNjcmlwdD4="}}`, code: http.StatusUnprocessableEntity},
	} {
		t.Run(test.name, func(t *testing.T) {
			if response := request(test.body); response.Code != test.code {
				t.Fatalf("status=%d want %d body=%s", response.Code, test.code, response.Body.String())
			}
		})
	}
	encoded := "data:image/png;base64," + base64.StdEncoding.EncodeToString(make([]byte, maxBrandingImageBytes+1))
	if response := request(`{"branding":{"logo":"` + encoded + `"}}`); response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized image status=%d want %d body=%s", response.Code, http.StatusRequestEntityTooLarge, response.Body.String())
	}
}

func TestAdminBrandingFormLocalizesBrandingFields(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	h.config.Server.I18n.Enabled = true
	request := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/branding", nil)
	request.Header.Set("Accept-Language", "de")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET admin branding status=%d body=%s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, want := range []string{
		"Markenauftritt und SEO", "Öffentliche Identität, Suchmetadaten und Standarddesign verwalten.", "Markenauftritt", "Titel",
		"Slogan (Standardsprache)", "Beschreibungsübersetzungen (JSON-Objekt nach Sprache)",
		"Logo-URL, Data-URI oder Asset-Name", "Logo hochladen", "Standarddesign", "Dunkel", "Hell", "Automatisch",
		"Suchmetadaten", "Schlüsselwörter (durch Kommas getrennt)", "OpenGraph-Bild hochladen",
		"Alle Seiten für Suchmaschinen sperren", "OpenGraph-Tags aktivieren", "Zusammenfassung mit großem Bild",
		"Website-Verifizierung", "Benutzerdefinierte Verifizierungs-Tags (JSON-Array)", "Markenauftritt speichern",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("German admin branding page omits %q", want)
		}
	}
	for _, untranslated := range []string{
		"Branding and SEO", "Manage the public identity", "Logo URL, data URI, or asset name",
		"Default theme", "Search metadata", "Keywords (comma separated)", "Save branding",
		"Tagline (default language)", "Description translations (JSON object by language)",
	} {
		if strings.Contains(body, untranslated) {
			t.Errorf("German admin branding page contains untranslated label %q", untranslated)
		}
	}
}

func TestAdminBrandingFormStoresPrivateImageUpload(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	h.dataDir = t.TempDir()
	h.cacheDir = t.TempDir()
	h.config.Server.Branding.Tagline = config.LocalizedText{IsMap: true, Translations: map[string]string{"en": "Fast DNS", "de": "Schnelles DNS"}}
	h.config.Server.Branding.Description = config.LocalizedText{IsMap: true, Translations: map[string]string{"en": "Authoritative DNS", "de": "Autoritatives DNS"}}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	values := map[string]string{
		"title": "Example DNS", "tagline": "Fast DNS", "description": "Authoritative DNS",
		"tagline_translations":     `{"en":"Fast DNS","de":"Schnelles DNS"}`,
		"description_translations": `{"en":"Authoritative DNS","de":"Autoritatives DNS"}`,
		"logo":                     "", "favicon": "", "seo.opengraph.image": "", "keywords": "dns, hosting",
		"author": "Example Team", "seo.twitter.site": "@example", "title_separator": " - ",
		"seo.canonical_url": "", "theme": "dark", "accent": "", "meta_tags": "{}",
		"opengraph_type": "website", "opengraph_site_name": "Example DNS",
		"twitter_card": "summary_large_image", "twitter_creator": "@author", "verify_custom": "[]",
	}
	for key, value := range values {
		if err := form.WriteField(key, value); err != nil {
			t.Fatalf("WriteField %s: %v", key, err)
		}
	}
	var imageBytes bytes.Buffer
	imageSource := image.NewRGBA(image.Rect(0, 0, 2, 2))
	imageSource.Set(0, 0, color.RGBA{R: 32, G: 128, B: 240, A: 255})
	if err := png.Encode(&imageBytes, imageSource); err != nil {
		t.Fatalf("encode upload: %v", err)
	}
	for _, field := range []string{"logo_file", "favicon_file", "og_image_file"} {
		file, err := form.CreateFormFile(field, field+".png")
		if err != nil {
			t.Fatalf("CreateFormFile %s: %v", field, err)
		}
		if _, err := file.Write(imageBytes.Bytes()); err != nil {
			t.Fatalf("write upload %s: %v", field, err)
		}
	}
	if err := form.Close(); err != nil {
		t.Fatalf("close form: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/branding", &body)
	request.Header.Set("Content-Type", form.FormDataContentType())
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("POST branding status=%d body=%s", response.Code, response.Body.String())
	}
	if h.config.Server.Branding.Tagline.Translations["de"] != "Schnelles DNS" || h.config.Server.Branding.Description.Translations["de"] != "Autoritatives DNS" {
		t.Fatalf("branding form discarded localized translations: tagline=%+v description=%+v", h.config.Server.Branding.Tagline, h.config.Server.Branding.Description)
	}
	name := h.config.Server.Branding.Logo
	path := filepath.Join(h.dataDir, "assets", name)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 || name == "" {
		t.Fatalf("uploaded image was not stored privately: name=%q info=%v err=%v", name, info, err)
	}
	variants, err := os.ReadDir(filepath.Join(h.cacheDir, "branding-images"))
	if err != nil || len(variants) != 9 {
		t.Fatalf("upload derivatives = %d, err=%v; want 2 logo, 6 favicon, and 1 OG variants", len(variants), err)
	}
}
