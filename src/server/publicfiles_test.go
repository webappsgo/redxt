package server

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/swagger"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestPublicFilesAreMountedAndRespectSitemapScope(t *testing.T) {
	o := testOptions(t)
	o.Config.Web.Robots.Allow = []string{"/", "/api"}
	o.Config.Web.Robots.Deny = []string{"/server/privacy"}
	o.Routes.RouteRegistry = NewRouteRegistry(nil, nil)
	for _, page := range []struct {
		path    string
		sitemap bool
	}{
		{path: "/server/about", sitemap: true},
		{path: "/server/help", sitemap: true},
		{path: "/server/help/mcp", sitemap: true},
		{path: "/server/privacy", sitemap: true},
		{path: "/server/preferences", sitemap: true},
		{path: "/server/preferences/sync", sitemap: true},
		{path: "/server/preferences/tokens"},
		{path: "/server/auth/login"},
		{path: "/server/contact"},
		{path: "/server/terms", sitemap: true},
	} {
		metadata := PageMetadata{Path: page.path, Sitemap: page.sitemap}
		if err := o.Routes.RouteRegistry.Add(Route{
			Method: http.MethodGet, Kind: "page", Path: page.path, Page: &metadata,
			Handler: stubHandler(page.path),
		}); err != nil {
			t.Fatalf("register page %s: %v", page.path, err)
		}
	}
	o.Routes.SwaggerUI = stubHandler("swagger")
	o.Routes.GraphQLUI = nil
	o.URLVars = urlvars.New(urlvars.Options{Domain: "example.com", SkipPublicIPDetection: true})

	robots := do(t, o, http.MethodGet, "/robots.txt", nil)
	if robots.Code != http.StatusOK {
		t.Fatalf("GET /robots.txt = %d: %s", robots.Code, robots.Body.String())
	}
	for _, want := range []string{"Allow: /", "Allow: /api", "Disallow: /server/privacy", "Disallow: /server/administration", "Sitemap: http://example.com/sitemap.xml"} {
		if !strings.Contains(robots.Body.String(), want) {
			t.Errorf("robots.txt missing %q: %s", want, robots.Body.String())
		}
	}

	sitemap := do(t, o, http.MethodGet, "/sitemap.xml", nil)
	if sitemap.Code != http.StatusOK {
		t.Fatalf("GET /sitemap.xml = %d: %s", sitemap.Code, sitemap.Body.String())
	}
	var document struct {
		URLs []struct {
			Location string `xml:"loc"`
		} `xml:"url"`
	}
	if err := xml.Unmarshal(sitemap.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode sitemap: %v", err)
	}
	got := make([]string, 0, len(document.URLs))
	for _, entry := range document.URLs {
		got = append(got, entry.Location)
		if parsed, err := url.Parse(entry.Location); err != nil || parsed.Scheme == "" || parsed.Host == "" {
			t.Errorf("sitemap location is not absolute: %q", entry.Location)
		}
	}
	joined := strings.Join(got, "\n")
	for _, want := range []string{"http://example.com/", "http://example.com/server/about", "http://example.com/server/terms", "http://example.com/server/help/mcp", "http://example.com/server/docs/swagger"} {
		if !strings.Contains(joined, want) {
			t.Errorf("sitemap missing %q: %v", want, got)
		}
	}
	for _, excluded := range []string{"/server/privacy", "/server/preferences/tokens", "/server/auth/login", "/server/contact", "/server/docs/graphql", "/api/"} {
		if strings.Contains(joined, excluded) {
			t.Errorf("sitemap contains excluded path %q: %v", excluded, got)
		}
	}
}

func TestPublicFeedsAreEmptyValidAndConditionallyCached(t *testing.T) {
	o := testOptions(t)
	o.URLVars = urlvars.New(urlvars.Options{Domain: "example.com", SkipPublicIPDetection: true})
	for _, tc := range []struct {
		path        string
		contentType string
		root        string
	}{
		{path: "/feed.xml", contentType: "application/atom+xml; charset=utf-8", root: "feed"},
		{path: "/rss.xml", contentType: "application/rss+xml; charset=utf-8", root: "rss"},
	} {
		response := do(t, o, http.MethodGet, tc.path, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", tc.path, response.Code, response.Body.String())
		}
		if got := response.Header().Get("Content-Type"); got != tc.contentType {
			t.Errorf("%s content type = %q, want %q", tc.path, got, tc.contentType)
		}
		if response.Header().Get("Cache-Control") != "public, max-age=300" || response.Header().Get("ETag") == "" || response.Header().Get("Last-Modified") == "" {
			t.Errorf("%s missing public cache validators: %v", tc.path, response.Header())
		}
		if !strings.Contains(response.Body.String(), "http://example.com/") {
			t.Errorf("%s has no absolute feed origin: %s", tc.path, response.Body.String())
		}
		conditional := do(t, o, http.MethodGet, tc.path, map[string]string{"If-None-Match": response.Header().Get("ETag")})
		if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
			t.Errorf("conditional GET %s = %d body %q, want empty 304", tc.path, conditional.Code, conditional.Body.String())
		}
		conditional = do(t, o, http.MethodGet, tc.path, map[string]string{"If-Modified-Since": response.Header().Get("Last-Modified")})
		if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
			t.Errorf("date-conditional GET %s = %d body %q, want empty 304", tc.path, conditional.Code, conditional.Body.String())
		}
		head := do(t, o, http.MethodHead, tc.path, nil)
		if head.Code != http.StatusOK || head.Body.Len() != 0 {
			t.Errorf("HEAD %s = %d body length %d", tc.path, head.Code, head.Body.Len())
		}
		post := do(t, o, http.MethodPost, tc.path, nil)
		if post.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d, want 405", tc.path, post.Code)
		}
	}
}

func TestLLMSDiscoveryUsesRegistryAndSafeCustomSections(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Contact.General.Email = "api@example.com"
	cfg.Server.Contact.Security.Email = "security@example.com"
	cfg.Web.LLMS.CustomSections = []config.LLMSSection{{Title: "Operator notes", Content: `<script>alert(1)</script> [unsafe](javascript:alert(1)) [safe](/docs)`}}
	registry := swagger.NewRegistry()
	for _, op := range []swagger.Operation{
		{ID: "health", Method: http.MethodGet, Scope: swagger.ScopeRoot, Path: "/server/healthz", Summary: "Health", Auth: swagger.AuthNone, ResponseKind: swagger.KindJSON},
		{ID: "public", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/server/about", Summary: "About", Auth: swagger.AuthNone, ResponseKind: swagger.KindJSON},
		{ID: "private", Method: http.MethodPost, Scope: swagger.ScopeAPI, Path: "/users/tokens", Summary: "Create token", Auth: swagger.AuthBearer, ResponseKind: swagger.KindJSON},
		{ID: "admin", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/server/custom-console/users", Tag: "admin", Summary: "Admin", Auth: swagger.AuthBearer, ResponseKind: swagger.KindJSON},
		{ID: "metrics", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/server/custom-metrics", Summary: "Metrics", Auth: swagger.AuthBearer, Internal: true, ResponseKind: swagger.KindJSON},
	} {
		if err := registry.Register(op); err != nil {
			t.Fatalf("Register(%s): %v", op.ID, err)
		}
	}
	routes := NewRouteRegistry(nil, nil)
	for _, operation := range registry.Operations() {
		if err := routes.DeclareOperation(operation, cfg.APIBasePath(), strings.TrimPrefix(cfg.AdminBasePath(), "/server/")); err != nil {
			t.Fatalf("declare route %s: %v", operation.ID, err)
		}
	}
	public := newPublicFiles(cfg, urlvars.New(urlvars.Options{Domain: "example.com", SkipPublicIPDetection: true}), registry, routes, "")
	for _, path := range []string{"/.well-known/llms.txt", "/llms.txt"} {
		recorder := httptest.NewRecorder()
		public.llms(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		body := recorder.Body.String()
		if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("GET %s = %d, content type %q", path, recorder.Code, recorder.Header().Get("Content-Type"))
		}
		for _, want := range []string{"# redxt", "http://example.com/api/v1", "Authentication: Bearer", "http://example.com/api/v1/server/mcp", "GET /server/healthz", "GET /api/v1/server/about", "POST /api/v1/users/tokens", "API issues: api@example.com", "Security: security@example.com", "&lt;script&gt;", "[safe](/docs)"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s missing %q: %s", path, want, body)
			}
		}
		for _, absent := range []string{"/server/custom-console", "/server/custom-metrics", "javascript:", "<script>"} {
			if strings.Contains(body, absent) {
				t.Errorf("%s includes excluded/unsafe value %q: %s", path, absent, body)
			}
		}
		head := httptest.NewRecorder()
		public.llms(head, httptest.NewRequest(http.MethodHead, path, nil))
		if head.Code != http.StatusOK || head.Body.Len() != 0 {
			t.Errorf("HEAD %s = %d with body length %d", path, head.Code, head.Body.Len())
		}
	}
}

func TestLLMSOperatorFileOverridesGeneratedContent(t *testing.T) {
	data := t.TempDir()
	filename := filepath.Join(data, "web", ".well-known", "llms.txt")
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte("operator content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	public := newPublicFiles(config.DefaultConfig(), nil, nil, nil, data)
	recorder := httptest.NewRecorder()
	public.llms(recorder, httptest.NewRequest(http.MethodGet, "/llms.txt", nil))
	if recorder.Code != http.StatusOK || recorder.Body.String() != "operator content\n" {
		t.Fatalf("override response = %d %q", recorder.Code, recorder.Body.String())
	}
}

func TestLLMSOverlayResponsesBypassOperatorFileAndHideClearnetEmails(t *testing.T) {
	data := t.TempDir()
	filename := filepath.Join(data, "web", ".well-known", "llms.txt")
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte("operator@example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.Contact.General.Email = "general@example.test"
	cfg.Server.Contact.Security.Email = "security@example.test"
	cfg.Server.Tor.ContactEmail = "tor@example.onion"
	urls := urlvars.New(urlvars.Options{Domain: "example.com", OnionAddress: "hidden.onion", SkipPublicIPDetection: true})
	public := newPublicFiles(cfg, urls, nil, nil, data)

	for _, tc := range []struct {
		name      string
		host      string
		wantEmail string
	}{
		{name: "tor", host: "hidden.onion", wantEmail: "tor@example.onion"},
		{name: "i2p", host: "site.b32.i2p"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/llms.txt", nil)
			recorder := httptest.NewRecorder()
			public.llms(recorder, request)
			body := recorder.Body.String()
			if recorder.Code != http.StatusOK || strings.Contains(body, "operator@example.test") || strings.Contains(body, "general@example.test") || strings.Contains(body, "security@example.test") {
				t.Fatalf("%s llms response exposed operator content or clearnet contact: %d %s", tc.name, recorder.Code, body)
			}
			if tc.wantEmail != "" && !strings.Contains(body, tc.wantEmail) {
				t.Fatalf("%s llms response omitted overlay contact %q: %s", tc.name, tc.wantEmail, body)
			}
		})
	}
}
