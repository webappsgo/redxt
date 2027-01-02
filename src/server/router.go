package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/offline"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/ssl"
	"github.com/webappsgo/redxt/src/swagger"
)

// Routes carries the handlers the router mounts. A nil field means the
// PART that owns that surface is not wired in yet, and the router simply
// does not mount its paths; the routes that PART 14 itself owns (the
// index, health, and autodiscover) fall back to handlers built here.
type Routes struct {
	// RouteRegistry is the process-wide inventory shared by every HTTP surface.
	RouteRegistry *RouteRegistry
	// APIRegistry is the validated route contract shared by discovery documents.
	APIRegistry *swagger.Registry
	// Index answers GET / with the web interface.
	Index http.Handler
	// DebugComponents serves the operator-authenticated component gallery.
	DebugComponents http.Handler
	// DNSQuery serves DNS wire messages over HTTPS at /dns-query.
	DNSQuery http.Handler
	// Health answers the frontend health routes with content
	// negotiation. When nil, the router builds one from Options.
	Health http.Handler
	// HealthAPI answers the API health routes, defaulting to JSON.
	// When nil, the router builds one from Options.
	HealthAPI http.Handler
	// Autodiscover answers /api/autodiscover. When nil, the router
	// builds one from Options.
	Autodiscover http.Handler
	// AuthCheck verifies a bearer credential for CLI setup and diagnostics.
	AuthCheck http.Handler
	// CLIBinaries streams operator-provisioned CLI release assets.
	CLIBinaries http.Handler
	// AgentBinaries streams operator-provisioned agent release assets.
	AgentBinaries http.Handler
	// UserAgentBinaries streams agent releases through a user-scoped route.
	UserAgentBinaries http.Handler
	// OrgAgentBinaries streams agent releases through an organization-scoped route.
	OrgAgentBinaries http.Handler
	// AgentInstaller serves the POSIX bootstrap script.
	AgentInstaller http.Handler
	// SwaggerUI serves the interactive REST explorer (PART 14).
	SwaggerUI http.Handler
	// SwaggerSpec serves the OpenAPI JSON document (PART 14).
	SwaggerSpec http.Handler
	// GraphQLUI serves the GraphiQL explorer (PART 14).
	GraphQLUI http.Handler
	// GraphQLAPI answers GraphQL POST queries (PART 14).
	GraphQLAPI http.Handler
	// Metrics serves the Prometheus surface (PART 21).
	Metrics http.Handler
	// PWA serves the manifest, service worker, and build-stamped static assets (PART 16).
	PWA http.Handler
	// Admin serves the admin panel (PART 17).
	Admin http.Handler
	// AdminAPI serves the bearer-authenticated admin API (PART 17).
	AdminAPI http.Handler
	// ACME serves the HTTP-01 challenge tree (PART 15). When nil, the
	// router falls back to the TLS provider's own challenge handler.
	ACME http.Handler
	// Users serves the server-rendered Regular User, organization and
	// custom-domain pages (PART 34, 35, 36).
	Users http.Handler
	// UsersPrefixes are the patterns Users is mounted on. The handler
	// routes the full path itself, so nothing is stripped here.
	UsersPrefixes []string
	// UsersAPI serves the versioned REST surface for the same PARTs.
	UsersAPI http.Handler
	// UsersAPIPrefixes are the patterns UsersAPI is mounted on.
	UsersAPIPrefixes []string
	// SecurityWeb and SecurityAPI expose coordinated disclosure pages even
	// when the Regular User subsystem is disabled.
	SecurityWeb http.Handler
	SecurityAPI http.Handler
	// Reports accepts anonymous, rate-limited browser reports.
	Reports http.Handler
	// MCP exposes the authenticated API operations through Streamable HTTP.
	MCP http.Handler
	// PublicHost dispatches public virtual-host paths not claimed by the main router.
	PublicHost func(http.ResponseWriter, *http.Request) bool
}

// NewRouter builds the complete route tree from the endpoint table in
// AI.md PART 14, "Root-Level Endpoints".
//
// Every unversioned /api alias is mounted on the same handler value as
// its versioned path, never as a redirect, exactly as PART 14 requires.
func NewRouter(o Options) *http.ServeMux {
	mux := http.NewServeMux()
	mounted := func(condition string) bool {
		switch condition {
		case "healthz.root_alias":
			return o.Config != nil && o.Config.Server.Healthz.Root.Enabled
		case "metrics.enabled":
			return o.Config != nil && o.Config.Metrics.Enabled
		case "metrics.root_alias":
			return o.Config != nil && o.Config.Metrics.Enabled && o.Config.Metrics.Root.Enabled
		default:
			return false
		}
	}
	registry := o.Routes.RouteRegistry
	if registry == nil {
		registry = NewRouteRegistry(mux, mounted)
	} else {
		registry = registry.Fork(mux, mounted, "")
	}
	registry.SetOperationLookup(func(routePath string) []swagger.Operation {
		if o.Routes.APIRegistry == nil {
			return nil
		}
		adminSegment := strings.TrimPrefix(o.Config.AdminBasePath(), "/server/")
		matched := make([]swagger.Operation, 0, 1)
		for _, operation := range o.Routes.APIRegistry.Operations() {
			path := strings.ReplaceAll(operation.FullPath(o.Config.APIBasePath()), "{admin_path}", adminSegment)
			if routePathPatternMatches(routePath, path) {
				operation.Scope = swagger.ScopeRoot
				operation.Path = path
				matched = append(matched, operation)
			}
		}
		return matched
	})
	transferLimiter := o.TransferLimiter
	if transferLimiter == nil {
		transferLimiter = middleware.NewTransferLimiter()
	}
	transferHandler := func(class string, next http.Handler) http.Handler {
		clientIP := func(r *http.Request) string {
			if o.URLVars == nil {
				return ""
			}
			return o.URLVars.ClientIP(r)
		}
		limited := transferLimiter.Wrap(class, func() int { return config.DefaultTransfersPerClient }, clientIP, next)
		return middleware.RequestTimeout(class, func() middleware.RequestTimeoutPolicy {
			return middleware.RequestTimeoutPolicy{
				Read: o.Config.Limit.Timeout.Read.Duration(), Write: o.Config.Limit.Timeout.Write.Duration(), Stall: config.DefaultTransferStallTimeout, MaxBodySize: int64(o.Config.Limit.MaxBodySize),
			}
		}, limited)
	}

	routes := o.Routes
	if routes.Health == nil {
		routes.Health = NewHealthHandler(o, NegotiateHealthFrontend)
	}
	if routes.HealthAPI == nil {
		routes.HealthAPI = NewHealthHandler(o, httputil.NegotiateAPI)
	}
	if routes.Autodiscover == nil {
		routes.Autodiscover = NewAutodiscoverHandler(o)
	}
	if routes.AuthCheck == nil && routes.UsersAPI == nil {
		routes.AuthCheck = NewTokenCheckHandler()
	}
	if routes.CLIBinaries == nil {
		routes.CLIBinaries = NewCLIBinaryHandler(o)
	}
	if routes.AgentBinaries == nil {
		routes.AgentBinaries = NewAgentBinaryHandler(o)
	}
	if routes.UsersAPI != nil && routes.UserAgentBinaries == nil {
		routes.UserAgentBinaries = NewUserAgentBinaryHandler(o)
	}
	if routes.UsersAPI != nil && o.Config != nil && o.Config.Server.Users.Enabled && o.Config.Server.Orgs.Enabled && routes.OrgAgentBinaries == nil {
		routes.OrgAgentBinaries = NewOrgAgentBinaryHandler(o)
	}
	if routes.AgentInstaller == nil {
		routes.AgentInstaller = NewAgentInstallerHandler()
	}
	if routes.Index == nil {
		routes.Index = newIndexHandler(o)
	}
	if routes.PWA != nil {
		mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: "/manifest.json", Handler: routes.PWA})
		mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: "/sw.js", Handler: routes.PWA})
		mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: "/static/", Handler: routes.PWA})
	}
	mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: "/branding-assets/{name}", Handler: brandingAssetHandler(o.Paths.Data)})
	mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: "/branding-cache/{name}", Handler: brandingCacheHandler(o.Paths.Cache)})
	if routes.ACME == nil && o.TLS != nil {
		routes.ACME = o.TLS.HTTP01Handler()
	}

	api := o.Config.APIBasePath()
	if routes.Reports != nil {
		mustAddRoute(registry, Route{Method: http.MethodPost, Kind: "api", Path: api + "/server/reports/{name}", Handler: routes.Reports})
	}
	pageInventory := o.Routes.RouteRegistry
	if pageInventory == nil {
		pageInventory = registry
	}
	publicFiles := newPublicFiles(o.Config, o.URLVars, routes.APIRegistry, pageInventory, o.Paths.Data)
	mustAddRoute(registry, Route{Kind: "page", Path: "/robots.txt", Handler: http.HandlerFunc(publicFiles.robots)})
	mustAddRoute(registry, Route{Kind: "page", Path: "/.well-known/llms.txt", Handler: http.HandlerFunc(publicFiles.llms)})
	mustAddRoute(registry, Route{Kind: "page", Path: "/llms.txt", Handler: http.HandlerFunc(publicFiles.llms)})
	mustAddRoute(registry, Route{Kind: "page", Path: "/sitemap.xml", Handler: http.HandlerFunc(publicFiles.sitemap)})
	mustAddRoute(registry, Route{Kind: "page", Path: "/feed.xml", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { publicFiles.feed(w, r, true) })})
	mustAddRoute(registry, Route{Kind: "page", Path: "/rss.xml", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { publicFiles.feed(w, r, false) })})

	// The frontend surface.
	mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: "/{$}", Handler: routes.Index})
	if o.Debug && routes.DebugComponents != nil {
		mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "internal", Internal: true, Path: "/debug/components", Handler: routes.DebugComponents})
	}
	if routes.DNSQuery != nil {
		mount(registry, "api", false, "", routes.DNSQuery, http.MethodGet, "/dns-query")
		mount(registry, "api", false, "", routes.DNSQuery, http.MethodPost, "/dns-query")
	}
	mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: "/server/healthz", Handler: routes.Health})
	mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: "/healthz", MountedWhen: "healthz.root_alias", Handler: routes.Health})

	if routes.SwaggerUI != nil {
		mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: "/server/docs/swagger", Handler: routes.SwaggerUI})
	}
	if routes.GraphQLUI != nil {
		mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: "/server/docs/graphql", Handler: routes.GraphQLUI})
	}

	if routes.Metrics != nil {
		mount(registry, "internal", true, "metrics.enabled", routes.Metrics, http.MethodGet,
			"/server/metrics",
			"/server/metrics/{service}",
			"/api/metrics",
			"/api/metrics/{service}",
			api+"/server/metrics",
			api+"/server/metrics/{service}",
		)
		mount(registry, "internal", true, "metrics.root_alias", routes.Metrics, http.MethodGet,
			"/metrics", "/metrics/{service}")
	}

	if routes.Admin != nil {
		adminWeb := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			base := o.Config.AdminBasePath()
			if r.URL.Path != base && !strings.HasPrefix(r.URL.Path, base+"/") {
				http.NotFound(w, r)
				return
			}
			routes.Admin.ServeHTTP(w, r)
		})
		mustAddRoute(registry, Route{Kind: "page", Path: "/server/{adminSegment}", Handler: adminWeb})
		mustAddRoute(registry, Route{Kind: "page", Path: "/server/{adminSegment}/", Handler: adminWeb})
	}
	if routes.AdminAPI != nil {
		adminAPI := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			base := api + "/server/" + strings.TrimPrefix(o.Config.AdminBasePath(), "/server/") + "/"
			if !strings.HasPrefix(r.URL.Path, base) {
				_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
				return
			}
			routes.AdminAPI.ServeHTTP(w, r)
		})
		mustAddRoute(registry, Route{Kind: "api", Path: api + "/server/{adminSegment}/", Handler: adminAPI})
	}

	// The Regular User surfaces (PART 34, 35, 36). Both are mounted on
	// prefixes their own handler resolves, which keeps the route table
	// for those PARTs in one place instead of split across two files.
	if routes.Users != nil {
		mountPrefixes(registry, "page", false, routes.Users, routes.UsersPrefixes)
	}
	if routes.UsersAPI != nil {
		mountPrefixes(registry, "api", false, routes.UsersAPI, routes.UsersAPIPrefixes)
	}
	if routes.SecurityWeb != nil {
		mountPrefixes(registry, "page", false, routes.SecurityWeb, []string{"/.well-known/security.txt", "/server/security", "/server/security/", "/server/contact"})
	}
	if routes.SecurityAPI != nil {
		mountPrefixes(registry, "api", false, routes.SecurityAPI, []string{
			api + "/server/security", api + "/server/security.txt", api + "/server/security/",
		})
	}
	if routes.MCP != nil {
		mustAddRoute(registry, Route{Kind: "api", Path: api + "/server/mcp", Handler: routes.MCP})
		mustAddRoute(registry, Route{Kind: "api", Path: "/api/mcp", Handler: routes.MCP})
		mustAddRoute(registry, Route{Kind: "api", Path: "/mcp", Handler: routes.MCP})
	}

	// The API surface. Each alias shares the handler value with the
	// versioned path it aliases.
	mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "api", Path: api, Handler: routes.Autodiscover})
	mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "api", Path: "/api/autodiscover", Handler: routes.Autodiscover})
	if routes.AuthCheck != nil {
		mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "api", Path: api + "/server/auth/check", Handler: routes.AuthCheck})
	}
	mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "api", Path: api + "/cli/binaries/{filename}", Class: "download", Handler: transferHandler("download", routes.CLIBinaries)})
	mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "api", Path: api + "/agent/binaries/{filename}", Class: "download", Handler: transferHandler("download", routes.AgentBinaries)})
	if routes.UsersAPI != nil {
		mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "api", Path: api + "/users/agents/agent/binaries/{filename}", Class: "download", Handler: transferHandler("download", routes.UserAgentBinaries)})
	}
	if routes.OrgAgentBinaries != nil && routes.UsersAPI != nil && o.Config != nil && o.Config.Server.Users.Enabled && o.Config.Server.Orgs.Enabled {
		mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "api", Path: api + "/orgs/{slug}/agents/agent/binaries/{filename}", Class: "download", Handler: transferHandler("download", routes.OrgAgentBinaries)})
	}
	mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: "/install-agent", Handler: routes.AgentInstaller})
	mount(registry, "api", false, "", routes.HealthAPI, http.MethodGet,
		"/api/healthz", "/api/healthz.txt",
		api+"/server/healthz", api+"/server/healthz.txt",
	)

	if routes.SwaggerSpec != nil {
		mount(registry, "api", false, "", routes.SwaggerSpec, http.MethodGet, "/api/swagger", api+"/server/swagger")
	}
	if routes.GraphQLAPI != nil {
		mount(registry, "api", false, "", routes.GraphQLAPI, http.MethodPost, "/api/graphql", api+"/server/graphql")
		mount(registry, "api", false, "", routes.GraphQLAPI, http.MethodGet, "/api/graphql", api+"/server/graphql")
	}

	// The ACME HTTP-01 challenge tree is served in the clear on every
	// listener so a renewal succeeds even before a certificate exists.
	if routes.ACME != nil {
		mustAddRoute(registry, Route{Method: http.MethodGet, Kind: "page", Path: ssl.ChallengePathPrefix, Handler: routes.ACME})
	}

	mustAddRoute(registry, Route{Kind: "internal", Internal: true, Path: "/", Handler: notFoundHandler(o)})

	return mux
}

// mount registers one handler under several patterns with the same
// method, which is how PART 14's unversioned aliases avoid becoming
// redirects or duplicated handler code.
func mount(registry *RouteRegistry, kind string, internal bool, condition string, h http.Handler, method string, patterns ...string) {
	for _, p := range patterns {
		mustAddRoute(registry, Route{Method: method, Kind: kind, Internal: internal, MountedWhen: condition, Path: p, Handler: h})
	}
}

// mountPrefixes registers one handler under several path prefixes for
// every method, leaving method routing to the handler itself.
func mountPrefixes(registry *RouteRegistry, kind string, internal bool, h http.Handler, patterns []string) {
	for _, p := range patterns {
		if p == "" {
			continue
		}
		mustAddRoute(registry, Route{Kind: kind, Internal: internal, Path: p, Handler: h})
	}
}

func mustAddRoute(registry *RouteRegistry, route Route) {
	if err := registry.Add(route); err != nil {
		panic(err)
	}
}

func routePathPatternMatches(pattern, path string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for index, part := range patternParts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			continue
		}
		if part != pathParts[index] {
			return false
		}
	}
	return true
}

// notFoundHandler answers an unmatched path in the format the caller
// asked for, so a missing API route never returns an HTML error page.
func notFoundHandler(o Options) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o.Routes.PublicHost != nil && o.Routes.PublicHost(w, r) {
			return
		}
		WriteError(w, r, o, apierror.New(apierror.CodeNotFound))
	})
}

// newIndexHandler is the negotiated identity response used when a router
// is assembled without the shared server-rendered landing page. Production
// startup supplies Handler.Index through the regular-user route set.
func newIndexHandler(o Options) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := map[string]any{
			"name":    o.Config.Server.ApplicationName,
			"tagline": o.Config.Server.ApplicationTagline,
		}
		title := o.Config.Server.ApplicationName
		body := "<h1>" + escapeHTML(title) + "</h1>\n<p>" +
			escapeHTML(o.Config.Server.ApplicationTagline) + "</p>\n"
		theme := "dark"
		if cookie, err := r.Cookie("theme"); err == nil {
			theme = cookie.Value
		}
		language := i18n.DefaultLanguage
		if o.Config.Server.I18n.Enabled {
			language = i18n.LangFromRequestCookie(r, o.Config.Server.I18n.CookieName)
		}
		var consent struct {
			Essential   bool `json:"essential"`
			Preferences bool `json:"preferences"`
			Analytics   bool `json:"analytics"`
		}
		if cookie, err := r.Cookie("cookie_consent"); err == nil {
			if decoded, err := url.PathUnescape(cookie.Value); err == nil {
				_ = json.Unmarshal([]byte(decoded), &consent)
			}
		}
		ccpa, err := r.Cookie("ccpa_opt_out")
		variant := offline.Variant(theme, language, consent.Essential, consent.Preferences, consent.Analytics, err == nil && ccpa.Value == "true")
		WriteNegotiated(w, r, o, httputil.NegotiateFrontend, Payload{
			JSON: payload,
			Text: title + "\n" + o.Config.Server.ApplicationTagline + "\n",
			HTML: body,
			OfflinePublic: r.Method == http.MethodGet && strings.TrimSpace(r.Header.Get("Authorization")) == "" &&
				!hasRequestCookie(r, o.Config.Server.Session.User.CookieName) &&
				!hasRequestCookie(r, o.Config.Server.Session.Admin.CookieName) &&
				!hasRequestCookie(r, "partial_session"),
			OfflineVariant: variant,
		})
	})
}

func hasRequestCookie(r *http.Request, name string) bool {
	if name == "" {
		return false
	}
	_, err := r.Cookie(name)
	return err == nil
}
