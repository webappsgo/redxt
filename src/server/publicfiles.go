package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/swagger"
	"github.com/webappsgo/redxt/src/urlvars"
)

type publicFiles struct {
	config         *config.Config
	urls           *urlvars.Resolver
	pages          []string
	includeSwagger bool
	includeGraphQL bool
	registry       *swagger.Registry
	dataPath       string
}

// newPublicFiles constructs the always-on robots, sitemap and empty public
// syndication feeds required by AI.md PART 16.
func newPublicFiles(cfg *config.Config, urls *urlvars.Resolver, pages []string, swagger, graphQL bool, registry *swagger.Registry, dataPath string) *publicFiles {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if urls == nil {
		urls = urlvars.New(urlvars.Options{
			Listen: cfg.Server.Listen, Port: cfg.Server.Port, BaseURL: cfg.Server.BaseURL,
			PublicOrigin: cfg.Server.PublicOrigin,
			HTTPSServing: cfg.HTTPSPort() > 0, HTTPSPort: cfg.HTTPSPort(),
			Learning: urlvars.LearningOptions{
				Enabled: urlvars.Bool(cfg.Server.URLDetection.Learning), MinSamples: cfg.Server.URLDetection.MinSamples,
				SampleWindow: cfg.Server.URLDetection.SampleWindow.Duration(), LogChanges: urlvars.Bool(cfg.Server.URLDetection.LogChanges),
				LiveReload: urlvars.Bool(cfg.Server.URLDetection.LiveReload),
			},
			TrustedProxies: cfg.Server.TrustedProxies, OnionAddress: cfg.Server.Tor.OnionAddress,
			Mode: mode.Mode(cfg.Server.Mode), ProjectName: paths.ProjectName(),
		})
	}
	return &publicFiles{
		config: cfg, urls: urls, pages: append([]string(nil), pages...),
		includeSwagger: swagger, includeGraphQL: graphQL,
		registry: registry, dataPath: dataPath,
	}
}

// PreviewLLMS renders the same public document used by the well-known route.
func PreviewLLMS(cfg *config.Config, urls *urlvars.Resolver, registry *swagger.Registry, dataPath string, r *http.Request) (contentType, body, source, status string, err error) {
	if r == nil {
		return "", "", "", "", fmt.Errorf("server: llms preview requires a request")
	}
	request := r.Clone(r.Context())
	requestURL := *r.URL
	request.URL = &requestURL
	request.URL.Path = "/.well-known/llms.txt"
	preview := newPublicFiles(cfg, urls, nil, false, false, registry, dataPath)
	recorder := httptest.NewRecorder()
	preview.llms(recorder, request)
	response := recorder.Result()
	data, readErr := io.ReadAll(response.Body)
	if readErr != nil {
		_ = response.Body.Close()
		return "", "", "", "", readErr
	}
	if err := response.Body.Close(); err != nil {
		return "", "", "", "", err
	}
	if response.StatusCode != http.StatusOK {
		return "", "", "", "", fmt.Errorf("server: llms preview returned %d", response.StatusCode)
	}
	source = "generated"
	torRequest, i2pRequest := preview.overlayRequest(request)
	if dataPath != "" && !torRequest && !i2pRequest {
		if _, statErr := os.Stat(filepath.Join(dataPath, "web", ".well-known", "llms.txt")); statErr == nil {
			source = "data-dir override"
		}
	}
	return response.Header.Get("Content-Type"), string(data), source, "available", nil
}

var markdownLink = regexp.MustCompile(`\[([^\]]+)\]\(([^)]+)\)`)

func (p *publicFiles) llms(w http.ResponseWriter, r *http.Request) {
	if !publicFileMethod(w, r) {
		return
	}
	var body []byte
	var err error
	torRequest, i2pRequest := p.overlayRequest(r)
	if p.dataPath != "" && !torRequest && !i2pRequest {
		body, err = os.ReadFile(filepath.Join(p.dataPath, "web", ".well-known", "llms.txt"))
	} else {
		err = os.ErrNotExist
	}
	if err != nil && !os.IsNotExist(err) {
		http.Error(w, "llms.txt unavailable", http.StatusInternalServerError)
		return
	}
	if os.IsNotExist(err) {
		body = p.generatedLLMS(r)
	}
	w.Header().Add("Vary", "Accept-Language")
	w.Header().Add("Vary", "Cookie")
	p.write(w, r, "text/plain; charset=utf-8", body, time.Time{})
}

func (p *publicFiles) generatedLLMS(r *http.Request) []byte {
	cfg := p.config
	lang := i18n.LangFromRequestCookie(r, cfg.Server.I18n.CookieName)
	name := strings.TrimSpace(cfg.Server.Branding.Title)
	if name == "" {
		name = cfg.Server.ApplicationName
	}
	description := cfg.Server.Branding.Description.Resolve(lang, cfg.Server.I18n.DefaultLanguage)
	if description == "" {
		description = cfg.Server.Branding.Tagline.Resolve(lang, cfg.Server.I18n.DefaultLanguage)
	}
	if description == "" {
		description = cfg.Server.ApplicationTagline
	}
	apiBase := cfg.APIBasePath()
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n> %s\n\n", plainMarkdown(name), plainMarkdown(description))
	fmt.Fprintf(&b, "## API\nBase URL: %s\n", p.urls.BuildURL(r, apiBase))
	authentication := "none"
	hasBearer, hasSession := false, false
	for _, op := range discoveryOperations(p.registry, cfg.AdminBasePath()) {
		hasBearer = hasBearer || op.Auth == swagger.AuthBearer
		hasSession = hasSession || op.Auth == swagger.AuthSession
	}
	switch {
	case hasBearer && hasSession:
		authentication = "Bearer token or session authentication required for authenticated endpoints"
	case hasBearer:
		authentication = "Bearer token required for authenticated endpoints"
	case hasSession:
		authentication = "Session authentication required for authenticated endpoints"
	}
	fmt.Fprintf(&b, "Authentication: %s\n", authentication)
	limit := cfg.Server.RateLimit.Read
	perMinute := limit.Requests
	if window := limit.Window.Duration(); window > 0 {
		perMinute = int(float64(limit.Requests) * float64(time.Minute) / float64(window))
	}
	fmt.Fprintf(&b, "Rate limit: %s requests/minute\n", strconv.Itoa(perMinute))
	fmt.Fprintf(&b, "MCP: %s (Streamable HTTP; Bearer token required; use a %s token)\n", p.urls.BuildURL(r, apiBase+"/server/mcp"), mcpTokenKind(cfg))
	if cfg.Web.LLMS.IncludeEndpoints {
		b.WriteString("\n## Endpoints\n")
		ops := discoveryOperations(p.registry, cfg.AdminBasePath())
		for _, op := range ops {
			path := op.Path
			if op.Scope == swagger.ScopeAPI {
				path = apiBase + path
			}
			auth := ""
			if op.Auth != swagger.AuthNone {
				auth = " (" + string(op.Auth) + " required)"
			}
			fmt.Fprintf(&b, "- %s %s - %s%s\n", op.Method, path, plainMarkdown(op.Summary), auth)
		}
	}
	capabilities := discoveryCapabilities(cfg, p.registry)
	b.WriteString("\n## Capabilities\n")
	for _, capability := range capabilities {
		fmt.Fprintf(&b, "- %s\n", plainMarkdown(capability))
	}
	torRequest, i2pRequest := p.overlayRequest(r)
	if torRequest {
		if email := strings.TrimSpace(cfg.Server.Tor.ContactEmail); email != "" {
			fmt.Fprintf(&b, "\n## Contact\n%s\n", plainMarkdown(email))
		}
	} else if !i2pRequest {
		if email := strings.TrimSpace(cfg.Server.Contact.General.Email); email != "" {
			fmt.Fprintf(&b, "\n## Contact\nAPI issues: %s\n", plainMarkdown(email))
		}
		if email := strings.TrimSpace(cfg.Server.Contact.Security.Email); email != "" {
			if strings.Contains(b.String(), "## Contact\n") {
				fmt.Fprintf(&b, "Security: %s\n", plainMarkdown(email))
			} else {
				fmt.Fprintf(&b, "\n## Contact\nSecurity: %s\n", plainMarkdown(email))
			}
		}
	}
	if cfg.Web.LLMS.IncludeSchemas && p.registry != nil {
		b.WriteString("\n## Schemas\n")
		for _, typ := range p.registry.Types() {
			fmt.Fprintf(&b, "### %s\n", plainMarkdown(typ.Name))
			if typ.Description != "" {
				fmt.Fprintf(&b, "%s\n", plainMarkdown(typ.Description))
			}
			for _, field := range typ.Fields {
				fmt.Fprintf(&b, "- %s (%s)%s\n", plainMarkdown(field.Name), field.Kind, map[bool]string{true: ", required", false: ""}[field.Required])
			}
		}
	}
	for _, section := range cfg.Web.LLMS.CustomSections {
		fmt.Fprintf(&b, "\n## %s\n%s\n", plainMarkdown(section.Title), safeMarkdown(section.Content))
	}
	return []byte(b.String())
}

func (p *publicFiles) overlayRequest(r *http.Request) (tor, i2p bool) {
	_, fqdn, _ := p.urls.URLVars(r)
	fqdn = strings.ToLower(strings.TrimSuffix(fqdn, "."))
	tor = strings.HasSuffix(fqdn, ".onion")
	i2p = strings.HasSuffix(fqdn, ".b32.i2p")
	if !i2p && r != nil {
		host := r.Host
		if parsed, err := url.Parse("http://" + host); err == nil {
			host = parsed.Hostname()
		}
		i2p = strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".b32.i2p")
	}
	return tor, i2p
}

func discoveryOperations(registry *swagger.Registry, adminPath string) []swagger.Operation {
	if registry == nil {
		return nil
	}
	var out []swagger.Operation
	for _, op := range registry.Operations() {
		path := op.Path
		adminPathMatches := adminPath != "" && (path == adminPath || strings.HasPrefix(path, strings.TrimSuffix(adminPath, "/")+"/"))
		if op.Internal || strings.EqualFold(op.Tag, "admin") || strings.EqualFold(op.Tag, "administration") || adminPathMatches {
			continue
		}
		if op.Scope == swagger.ScopeRoot {
			if path != "/server/healthz" {
				continue
			}
		} else if op.Scope != swagger.ScopeAPI || strings.Contains(path, "/server/administration") || strings.HasPrefix(path, "/internal/") || strings.Contains(path, "/metrics") {
			continue
		}
		out = append(out, op)
	}
	return out
}

func discoveryCapabilities(cfg *config.Config, registry *swagger.Registry) []string {
	values := map[string]bool{}
	if cfg.Server.Users.Enabled {
		values["User accounts and API tokens"] = true
	}
	if cfg.Server.Orgs.Enabled {
		values["Organizations"] = true
	}
	if cfg.Server.Users.Enabled && cfg.Server.Orgs.Enabled {
		values["Custom domains"] = true
	}
	if len(cfg.Server.Features.DDNS.ParentZones) > 0 {
		values["Dynamic DNS"] = true
	}
	if cfg.DNS.Enabled {
		values["DNS service"] = true
	}
	if cfg.Server.Tor.Expose || cfg.Server.Tor.OnionAddress != "" {
		values["Tor hidden service"] = true
	}
	for _, op := range discoveryOperations(registry, cfg.AdminBasePath()) {
		if op.Tag != "" && op.Tag != "default" {
			values[strings.ToUpper(op.Tag[:1])+op.Tag[1:]+" API"] = true
		}
	}
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	slices.Sort(out)
	return out
}

func mcpTokenKind(cfg *config.Config) string {
	if cfg.Server.Users.Enabled {
		return "usr_ (or org_)"
	}
	return "adm_"
}

func plainMarkdown(value string) string {
	return html.EscapeString(strings.ReplaceAll(strings.ReplaceAll(value, "\r", " "), "\n", " "))
}

func safeMarkdown(value string) string {
	value = strings.ReplaceAll(strings.ReplaceAll(value, "\r", ""), "<", "&lt;")
	value = strings.ReplaceAll(value, ">", "&gt;")
	return markdownLink.ReplaceAllStringFunc(value, func(link string) string {
		parts := markdownLink.FindStringSubmatch(link)
		parsed, err := url.Parse(strings.TrimSpace(parts[2]))
		if err != nil || (strings.ToLower(parsed.Scheme) != "https" && parsed.Scheme != "") || strings.HasPrefix(parts[2], "//") {
			return parts[1]
		}
		return link
	})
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
	case "/", "/server/about", "/server/terms", "/server/help", "/server/help/mcp", "/server/privacy", "/server/dpo", "/server/preferences", "/server/preferences/sync", "/server/docs/swagger", "/server/docs/graphql":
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
