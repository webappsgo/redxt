package server

import (
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/urlvars"
)

func TestPublicFilesAreMountedAndRespectSitemapScope(t *testing.T) {
	o := testOptions(t)
	o.Config.Web.Robots.Allow = []string{"/", "/api"}
	o.Config.Web.Robots.Deny = []string{"/server/privacy"}
	o.Routes.SitemapPages = []string{
		"/server/about", "/server/help", "/server/help/mcp", "/server/privacy",
		"/server/preferences", "/server/preferences/sync", "/server/preferences/tokens",
		"/server/auth/login", "/server/contact",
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
	for _, want := range []string{"http://example.com/", "http://example.com/server/about", "http://example.com/server/help/mcp", "http://example.com/server/docs/swagger"} {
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
