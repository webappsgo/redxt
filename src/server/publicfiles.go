package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/urlvars"
)

type publicFiles struct {
	config         *config.Config
	urls           *urlvars.Resolver
	pages          []string
	includeSwagger bool
	includeGraphQL bool
}

// newPublicFiles constructs the always-on robots, sitemap and empty public
// syndication feeds required by AI.md PART 16.
func newPublicFiles(cfg *config.Config, urls *urlvars.Resolver, pages []string, swagger, graphQL bool) *publicFiles {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if urls == nil {
		urls = urlvars.New(urlvars.Options{
			Listen: cfg.Server.Listen, Port: cfg.Server.Port, BaseURL: cfg.Server.BaseURL,
			TrustedProxies: cfg.Server.TrustedProxies, OnionAddress: cfg.Server.Tor.OnionAddress,
			Mode: mode.Mode(cfg.Server.Mode), ProjectName: paths.ProjectName(),
		})
	}
	return &publicFiles{
		config: cfg, urls: urls, pages: append([]string(nil), pages...),
		includeSwagger: swagger, includeGraphQL: graphQL,
	}
}

func (p *publicFiles) robots(w http.ResponseWriter, r *http.Request) {
	if !publicFileMethod(w, r) {
		return
	}
	lines := []string{"User-agent: *"}
	for _, path := range p.config.Web.Robots.Allow {
		lines = append(lines, "Allow: "+path)
	}
	denied := append([]string(nil), p.config.Web.Robots.Deny...)
	adminPath := p.config.AdminBasePath()
	if adminPath != "" {
		denied = append(denied, adminPath)
	}
	for _, path := range denied {
		lines = append(lines, "Disallow: "+path)
	}
	lines = append(lines, "Sitemap: "+p.urls.BuildURL(r, "/sitemap.xml"))
	p.write(w, r, "text/plain; charset=utf-8", []byte(strings.Join(lines, "\n")+"\n"), time.Time{})
}

type sitemapDocument struct {
	XMLName xml.Name     `xml:"urlset"`
	XMLNS   string       `xml:"xmlns,attr"`
	URLs    []sitemapURL `xml:"url"`
}

type sitemapURL struct {
	Location   string `xml:"loc"`
	LastMod    string `xml:"lastmod,omitempty"`
	ChangeFreq string `xml:"changefreq"`
	Priority   string `xml:"priority"`
}

func (p *publicFiles) sitemap(w http.ResponseWriter, r *http.Request) {
	if !publicFileMethod(w, r) {
		return
	}
	paths := []string{"/"}
	paths = append(paths, p.pages...)
	if p.includeSwagger {
		paths = append(paths, "/server/docs/swagger")
	}
	if p.includeGraphQL {
		paths = append(paths, "/server/docs/graphql")
	}
	paths = uniquePaths(paths)
	paths = sortPublicPaths(paths)
	urls := make([]sitemapURL, 0, min(len(paths), p.config.Server.SEO.Sitemap.MaxURLs))
	lastmod := ""
	if epoch := version.BuildEpoch(); epoch > 0 {
		lastmod = time.Unix(epoch, 0).UTC().Format("2006-01-02")
	}
	for _, path := range paths {
		if !isPublicFrontendPath(path) || !robotsAllows(p.config, path) {
			continue
		}
		priority, frequency := "0.8", "weekly"
		switch path {
		case "/":
			priority, frequency = "1.0", "daily"
		case "/server/docs/swagger", "/server/docs/graphql":
			priority = "0.7"
		}
		urls = append(urls, sitemapURL{
			Location: p.urls.BuildURL(r, path), LastMod: lastmod,
			ChangeFreq: frequency, Priority: priority,
		})
	}
	if limit := p.config.Server.SEO.Sitemap.MaxURLs; limit > 0 && len(urls) > limit {
		urls = urls[:limit]
	}
	body, err := xml.MarshalIndent(sitemapDocument{XMLNS: "http://www.sitemaps.org/schemas/sitemap/0.9", URLs: urls}, "", "  ")
	if err != nil {
		http.Error(w, "sitemap generation failed", http.StatusInternalServerError)
		return
	}
	modified := time.Time{}
	if epoch := version.BuildEpoch(); epoch > 0 {
		modified = time.Unix(epoch, 0).UTC()
	}
	p.write(w, r, "application/xml; charset=utf-8", append([]byte(xml.Header), body...), modified)
}

type atomFeed struct {
	XMLName xml.Name   `xml:"feed"`
	XMLNS   string     `xml:"xmlns,attr"`
	ID      string     `xml:"id"`
	Title   string     `xml:"title"`
	Updated string     `xml:"updated"`
	Links   []atomLink `xml:"link"`
}

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr,omitempty"`
}

type rssFeed struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Description string `xml:"description"`
}

func (p *publicFiles) feed(w http.ResponseWriter, r *http.Request, atom bool) {
	if !publicFileMethod(w, r) {
		return
	}
	now := time.Now().UTC().Truncate(5 * time.Minute)
	title := strings.TrimSpace(p.config.Server.SEO.Feed.Title)
	if title == "" {
		title = p.config.Server.ApplicationName
	}
	origin := p.urls.BuildURL(r, "/")
	var body []byte
	contentType := "application/rss+xml; charset=utf-8"
	if atom {
		contentType = "application/atom+xml; charset=utf-8"
		feedURL := p.urls.BuildURL(r, "/feed.xml")
		feed := atomFeed{
			XMLNS: "http://www.w3.org/2005/Atom", ID: origin, Title: title,
			Updated: now.Format(time.RFC3339),
			Links:   []atomLink{{Href: origin}, {Href: feedURL, Rel: "self"}},
		}
		encoded, err := xml.MarshalIndent(feed, "", "  ")
		if err != nil {
			http.Error(w, "feed generation failed", http.StatusInternalServerError)
			return
		}
		body = append([]byte(xml.Header), encoded...)
	} else {
		feed := rssFeed{Version: "2.0", Channel: rssChannel{Title: title, Link: origin, Description: title}}
		encoded, err := xml.MarshalIndent(feed, "", "  ")
		if err != nil {
			http.Error(w, "feed generation failed", http.StatusInternalServerError)
			return
		}
		body = append([]byte(xml.Header), encoded...)
	}
	p.write(w, r, contentType, body, now)
}

func (p *publicFiles) write(w http.ResponseWriter, r *http.Request, contentType string, body []byte, modified time.Time) {
	digest := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "public, max-age=300")
	if !modified.IsZero() {
		modified = modified.UTC().Truncate(time.Second)
		w.Header().Set("Last-Modified", modified.Format(http.TimeFormat))
	}
	if value := r.Header.Get("If-None-Match"); value != "" {
		if matchesETag(value, etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	} else if value := r.Header.Get("If-Modified-Since"); value != "" && !modified.IsZero() {
		if parsed, err := http.ParseTime(value); err == nil && !modified.After(parsed) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func matchesETag(value, etag string) bool {
	for _, candidate := range strings.Split(value, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}

func publicFileMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

func uniquePaths(paths []string) []string {
	seen := make(map[string]struct{}, len(paths))
	result := make([]string, 0, len(paths))
	for _, path := range paths {
		if _, exists := seen[path]; exists {
			continue
		}
		seen[path] = struct{}{}
		result = append(result, path)
	}
	return result
}

func isPublicFrontendPath(path string) bool {
	switch path {
	case "/", "/server/about", "/server/help", "/server/help/mcp", "/server/privacy", "/server/dpo", "/server/preferences", "/server/preferences/sync", "/server/docs/swagger", "/server/docs/graphql":
		return true
	default:
		return false
	}
}

func robotsAllows(cfg *config.Config, candidate string) bool {
	allowed := false
	for _, prefix := range cfg.Web.Robots.Allow {
		if strings.HasPrefix(candidate, strings.TrimSuffix(prefix, "/")) || prefix == "/" {
			allowed = true
		}
	}
	if !allowed {
		return false
	}
	denied := append(append([]string(nil), cfg.Web.Robots.Deny...), cfg.AdminBasePath())
	for _, prefix := range denied {
		prefix = strings.TrimSuffix(prefix, "/")
		if prefix != "" && (candidate == prefix || strings.HasPrefix(candidate, prefix+"/")) {
			return false
		}
	}
	return true
}

func sortPublicPaths(paths []string) []string {
	slices.Sort(paths)
	return paths
}
