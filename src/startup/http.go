package startup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/backup"
	"github.com/webappsgo/redxt/src/cache"
	"github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	dnsservice "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/graphql"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/metrics"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/pwa"
	"github.com/webappsgo/redxt/src/redirect"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/handler"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/ssl"
	"github.com/webappsgo/redxt/src/swagger"
	"github.com/webappsgo/redxt/src/update"
	"github.com/webappsgo/redxt/src/urlvars"
)

const (
	// httpShutdownTimeout bounds how long in-flight requests are given to
	// finish once graceful shutdown begins.
	httpShutdownTimeout = 30 * time.Second
	// databaseProbeTimeout bounds each health query independently.
	databaseProbeTimeout = 2 * time.Second
	// rateLimitFlushInterval matches the PART 10 hot-counter durability window.
	rateLimitFlushInterval = 30 * time.Second
)

// startHTTP performs step 18 of the AI.md PART 8 startup sequence: it
// resolves the URL variables every later stage depends on, brings up the
// certificate manager from AI.md PART 15, composes the PART 12
// middleware chain, and binds the listeners the PART 14 router serves.
//
// Binding is synchronous, so a port already in use fails startup rather
// than leaving a server that answers nothing.
func (s *Server) startHTTP(ctx context.Context) error {
	learnedScheme := s.restoreTrustedProxyScheme(ctx)
	learnedOrigins, err := database.ReadLearnedOriginEntries(ctx, s.ServerDB, time.Now().UTC())
	if err != nil && s.Log != nil {
		s.Log.Warnf("Could not restore trusted-proxy origins: %v", err)
	}
	s.startLearnedOriginPersistence(ctx)
	s.URLVars = s.newResolver(learnedScheme)
	urlOrigins := make([]urlvars.LearnedOrigin, 0, len(learnedOrigins))
	for _, origin := range learnedOrigins {
		urlOrigins = append(urlOrigins, urlvars.LearnedOrigin{Host: origin.Host, Scheme: origin.Scheme})
	}
	s.URLVars.SetLearnedOrigins(urlOrigins)
	if s.URLVars.StartupFQDN() == "" && s.Log != nil {
		s.Log.Warnf("Could not resolve an FQDN; generated URLs, links, HTTPS, and TLS DNS transports will be unavailable until one is configured or detected")
	}
	s.refreshHealthSnapshot(ctx)
	routeInventory := server.NewRouteRegistry(http.NewServeMux(), func(condition string) bool {
		switch condition {
		case "healthz.root_alias":
			return s.Config != nil && s.Config.Server.Healthz.Root.Enabled
		case "metrics.enabled":
			return s.Config != nil && s.Config.Metrics.Enabled
		case "metrics.root_alias":
			return s.Config != nil && s.Config.Metrics.Enabled && s.Config.Metrics.Root.Enabled
		default:
			return authProviderCondition(s.Config, condition)
		}
	})

	if err := s.openTLS(); err != nil {
		return err
	}

	adminSvc := s.openAdminService()
	s.adminNotifier = adminSvc
	if adminSvc != nil {
		notice, noticeErr := update.ClaimRollbackNotice(s.Paths.Data)
		if noticeErr != nil {
			if s.Log != nil {
				s.Log.Warnf("Could not claim update rollback notification: %v", noticeErr)
			}
		} else if notice != nil {
			adminSvc.NotifyUpdateFailure(ctx, notice.PreviousVersion, notice.AttemptedVersion, notice.FailureStage, notice.Reason)
			if err := update.CompleteRollbackNotice(s.Paths.Data, notice.AttemptedVersion); err != nil && s.Log != nil {
				s.Log.Warnf("Could not remove delivered update rollback notification: %v", err)
			}
		}
	}
	users, err := s.openUsers(adminSvc)
	if err != nil {
		return err
	}
	if users != nil {
		users.SetRouteRegistry(routeInventory)
		users.SetOverlayAddresses(s.overlayAddresses)
	}
	publicSecurity := users
	if publicSecurity == nil {
		pages, pageErr := template.New()
		if pageErr != nil {
			return pageErr
		}
		publicSecurity = handler.NewPublicSecurityHandler(s.Config, pages, securityIDProvider(s.ServerDB), securityThanksProvider(s.ServerDB), func(req *http.Request) (string, string) {
			proto, host, port := s.URLVars.URLVars(req)
			if host == "" {
				return "", ""
			}
			origin := string(proto) + "://" + host
			if port != "" {
				origin += ":" + port
			}
			return string(proto), origin
		})
		publicSecurity.SetContactProviders(
			s.securitySubmit,
			securityStatusProvider(s.ServerDB),
			contactMACProvider(s.ServerDB),
			captchaIssueProvider(s.ServerDB),
			captchaVerifyProvider(s.ServerDB),
			s.contactDeliver,
			func(ctx context.Context, ip, userAgent, prefix string) error {
				s.Log.Security("security.security_id_invalid", slog.String("ip", ip), slog.String("user_agent", userAgent), slog.String("security_id_hash", prefix))
				return nil
			},
			func(_ context.Context, event string, details map[string]any) error {
				attrs := make([]slog.Attr, 0, len(details))
				for key, value := range details {
					attrs = append(attrs, slog.Any(key, value))
				}
				s.Log.Security(event, attrs...)
				return nil
			},
			middleware.ClientIPFunc(s.URLVars),
		)
	}
	publicSecurity.SetRouteRegistry(routeInventory)
	publicSecurity.SetPGPProvider(securityPGPProvider(s.Paths.Config, s.ServerDB))
	publicSecurity.SetOverlayAddresses(s.overlayAddresses)
	if users == nil {
		publicSecurity.SetWellKnownDataDir(s.Paths.Data)
	}
	adminHandler, err := s.openAdminHandler(adminSvc, users)
	if err != nil {
		return err
	}
	if adminHandler != nil {
		adminHandler.SetRouteRegistry(routeInventory)
	}
	routes := s.mergeMetricsRoute(mergeAdminRoutes(userRoutes(users), adminHandler, s.SSL))
	routes.RouteRegistry = routeInventory
	routes.Reports = middleware.PublicReports(middleware.PublicReportOptions{
		CurrentConfig:       func() config.WebReports { return s.Config.Web.Reports },
		CSPReportsEnabled:   func() bool { return s.Config.Web.CSP.ReportsEnabled },
		CSPReportSampleRate: func() float64 { return s.Config.Web.CSP.ReportsSampleRate },
		ClientIP:            middleware.ClientIPFunc(s.URLVars),
		Log: func(security bool, event, ip, userAgent, route, reportType string, fields map[string]any) {
			attrs := []slog.Attr{
				slog.String("ip", ip), slog.String("user_agent", userAgent),
				slog.String("route", route), slog.String("report_type", reportType),
				slog.Any("fields", fields),
			}
			if security {
				s.Log.Security(event, attrs...)
				return
			}
			s.Log.Log(context.Background(), slog.LevelWarn, event, attrs...)
		},
	})
	var rdapStore *store.Store
	if s.UsersDB != nil {
		rdapStore = store.New(s.UsersDB)
	}
	routes.PublicHost = handler.PublicDataHosts(s.Config, s.URLVars, s.CVE, rdapStore)
	if s.Mode.Debug {
		galleryTemplates, templateErr := template.New()
		if templateErr != nil {
			return fmt.Errorf("load component gallery templates: %w", templateErr)
		}
		routes.DebugComponents = server.NewComponentGalleryHandler(s.Config, galleryTemplates)
	}
	routes.Autodiscover = server.NewAutodiscoverHandler(server.Options{
		Config: s.Config, URLVars: s.URLVars, Paths: s.Paths,
		LearnedHosts:     s.URLVars.LearnedHosts,
		OverlayAddresses: s.overlayAddresses,
		TrustedProxy:     middleware.TrustedProxyFunc(s.URLVars),
	})
	routes.HealthAPI = server.NewHealthHandler(server.Options{
		Config: s.Config, Mode: s.Mode.GetAppModeString(), Started: s.Started,
		HealthProbe: s.healthProbe, OverlayAddresses: s.overlayAddresses,
	}, httputil.NegotiateAPI)
	routes.SecurityWeb = publicSecurity.SecurityWeb()
	if users == nil {
		routes.SecurityAPI = publicSecurity.SecurityAPI()
	}
	routes.PWA = pwa.NewHandler(pwa.Options{
		Config:         s.Config,
		PublicCSS:      handler.PublicStylesheet(),
		AdminCSS:       admin.Stylesheet(),
		AdminJS:        admin.Script(),
		MaintenanceCSS: maintenanceCSS,
	})
	if adminHandler == nil && s.databaseMaintenance.Load() {
		panel, err := newDatabaseMaintenancePanel(s.Config, s.maintenanceHealth)
		if err != nil {
			return fmt.Errorf("build maintenance dashboard: %w", err)
		}
		routes.Admin = panel
	}
	if s.DNSQuery != nil {
		doh := dnsservice.NewDoHHandler(s.DNSQuery, func(req *http.Request) bool {
			proto, _, _ := s.URLVars.URLVars(req)
			return proto == urlvars.ProtoHTTPS
		})
		doh.SetCredentialAuthenticator(func(ctx context.Context, token string) (string, bool, error) {
			return database.FindDNSClientCredentialByDoHTokenHash(ctx, s.ServerDB, security.HashToken(token))
		})
		doh.SetClientIPResolver(middleware.ClientIPFunc(s.URLVars))
		routes.DNSQuery = doh
	}
	if err := s.addAPIDocumentation(&routes, users, adminHandler); err != nil {
		return err
	}
	if adminHandler != nil {
		securityWeb := publicSecurity.SecurityWeb()
		adminHandler.SetWellKnownPreview(func(req *http.Request, name string) (string, string, string, string, error) {
			if name == "llms.txt" {
				return server.PreviewLLMS(s.Config, s.URLVars, routes.APIRegistry, routes.RouteRegistry, s.Paths.Data, req)
			}
			if name != "security.txt" && name != "pgp-key.asc" {
				return "", "", "", "", http.ErrNotSupported
			}
			previewRequest := req.Clone(req.Context())
			previewRequest.URL = new(url.URL)
			*previewRequest.URL = *req.URL
			previewRequest.URL.Path = "/.well-known/" + name
			response := httptest.NewRecorder()
			securityWeb.ServeHTTP(response, previewRequest)
			result := response.Result()
			body, err := io.ReadAll(result.Body)
			if err != nil {
				_ = result.Body.Close()
				return "", "", "", "", err
			}
			if err := result.Body.Close(); err != nil {
				return "", "", "", "", err
			}
			if result.StatusCode != http.StatusOK {
				return result.Header.Get("Content-Type"), string(body), "generated", http.StatusText(result.StatusCode), fmt.Errorf("startup: %s preview returned %d", name, result.StatusCode)
			}
			return result.Header.Get("Content-Type"), string(body), publicSecurity.WellKnownSource(req, name), "available", nil
		})
	}

	s.prepareRateLimitCounters()
	tlsProvider := s.tlsProvider()
	preboundHTTP3 := s.privilegedListeners.http3
	if tlsProvider == nil && preboundHTTP3 != nil {
		_ = preboundHTTP3.Close()
		s.privilegedListeners.http3 = nil
		preboundHTTP3 = nil
	}
	httpServer, err := server.New(server.Options{
		Config:           s.Config,
		URLVars:          s.URLVars,
		Paths:            s.Paths,
		Log:              s.Log,
		Mode:             string(s.Mode.Mode),
		Debug:            s.Mode.Debug,
		Routes:           routes,
		Middleware:       s.middleware(users),
		TransferLimiter:  s.transferLimiter,
		TLS:              tlsProvider,
		HealthProbe:      s.healthProbe,
		LearnedHosts:     s.URLVars.LearnedHosts,
		OverlayAddresses: s.overlayAddresses,
		TrustedProxy:     middleware.TrustedProxyFunc(s.URLVars),
		VerifyBinaryToken: func(authCtx context.Context, presented, requiredScope string) bool {
			info, parseErr := security.ParseToken(presented)
			if parseErr != nil {
				return false
			}
			if requiredScope == "" && info.OwnerType == security.OwnerAdmin && s.Config.Server.Token != "" && security.VerifyTokenHash(presented, security.HashToken(s.Config.Server.Token)) {
				return true
			}
			switch info.OwnerType {
			case security.OwnerAdmin:
				return adminSvc != nil && adminSvc.VerifyBinaryBearer(authCtx, presented, requiredScope)
			case security.OwnerUser, security.OwnerOrg:
				if users == nil {
					return false
				}
				auth, authErr := users.Service().AuthenticateToken(authCtx, presented)
				return authErr == nil && auth.Token.OwnerType == string(info.OwnerType) && (requiredScope == "" || string(auth.Scope) == requiredScope)
			default:
				return false
			}
		},
		VerifyOrgAgentBinaryToken: func(authCtx context.Context, presented, slug string) bool {
			if users == nil || slug == "" {
				return false
			}
			auth, authErr := users.Service().AuthenticateToken(authCtx, presented)
			if authErr != nil || auth.Token.OwnerType != string(security.OwnerOrg) || auth.Scope != security.ScopeAgent {
				return false
			}
			orgID, orgErr := users.Service().OrgIDBySlug(authCtx, slug)
			return orgErr == nil && orgID == auth.Token.OwnerID
		},
		BinaryDownloadAudit: func(event string, details map[string]any) {
			attrs := make([]slog.Attr, 0, len(details))
			for key, value := range details {
				attrs = append(attrs, slog.Any(key, value))
			}
			s.Log.Security(event, attrs...)
		},
		ClientIP:      middleware.ClientIPFunc(s.URLVars),
		Started:       s.Started,
		PreboundHTTP:  s.privilegedListeners.http,
		PreboundHTTPS: s.privilegedListeners.https,
		PreboundHTTP3: preboundHTTP3,
	})
	if err != nil {
		return err
	}
	if err := httpServer.Start(ctx); err != nil {
		return err
	}
	s.HTTP = httpServer
	s.privilegedListeners.http = nil
	s.privilegedListeners.https = nil
	s.privilegedListeners.http3 = nil
	if err := s.startDoT(); err != nil {
		return err
	}
	if err := s.startDoQ(); err != nil {
		return err
	}

	s.issueCertificate(ctx)
	return nil
}

func (s *Server) addAPIDocumentation(routes *server.Routes, users *handler.Handler, adminHandler *admin.Handler) error {
	registry := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(registry, users != nil, s.Config.Server.Orgs.Enabled); err != nil {
		return fmt.Errorf("register server API documentation: %w", err)
	}
	if users != nil {
		if err := handler.RegisterAPIOperations(registry); err != nil {
			return fmt.Errorf("register user API documentation: %w", err)
		}
	}
	if err := registry.Validate(); err != nil {
		return fmt.Errorf("validate API documentation: %w", err)
	}
	if routes.RouteRegistry != nil {
		apiBase := s.Config.APIBasePath()
		adminPath := strings.TrimPrefix(s.Config.AdminBasePath(), "/server/")
		for _, operation := range registry.Operations() {
			if err := routes.RouteRegistry.DeclareOperation(operation, apiBase, adminPath); err != nil {
				return fmt.Errorf("declare API route %s %s: %w", operation.Method, operation.FullPath(apiBase), err)
			}
		}
		registry.SetOperationSource(routes.RouteRegistry.Operations)
	}
	if err := registry.Validate(); err != nil {
		return fmt.Errorf("validate shared route inventory: %w", err)
	}
	if adminHandler != nil {
		adminHandler.SetAPIOperationRegistry(registry)
	}
	routes.APIRegistry = registry
	if users != nil {
		users.SetMCPOperationRegistry(registry, routes.AdminAPI, map[string]http.Handler{
			"server.healthz": routes.HealthAPI,
		})
	}

	apiBase := s.Config.APIBasePath()
	info := swagger.DocumentInfo{Title: s.Config.Server.ApplicationName, Version: version.Version(), Description: s.Config.Server.ApplicationTagline}
	specOptions := swagger.Options{
		Registry: registry, Info: info, APIBasePath: apiBase,
		AdminPath: strings.TrimPrefix(s.Config.AdminBasePath(), "/server/"),
		SpecPath:  apiBase + "/server/swagger", GraphQLUIPath: "/server/docs/graphql",
		ServerURL: func(req *http.Request) string {
			return s.URLVars.BuildURL(req, s.URLVars.BaseURLPrefix(req))
		},
		URLPath:   func(req *http.Request, path string) string { return s.URLVars.BaseURLPrefix(req) + path },
		IsMounted: routes.RouteRegistry.IsMounted,
		IsListed:  routes.RouteRegistry.IsListed,
	}
	var err error
	if routes.SwaggerSpec, err = swagger.NewSpecHandler(specOptions); err != nil {
		return fmt.Errorf("build OpenAPI document: %w", err)
	}
	if routes.SwaggerUI, err = swagger.NewUIHandler(specOptions); err != nil {
		return fmt.Errorf("build Swagger UI: %w", err)
	}

	schema, err := graphql.BuildSchema(registry, apiBase)
	if err != nil {
		return fmt.Errorf("build GraphQL schema: %w", err)
	}
	resolvers := graphql.NewResolvers()
	if err := registerServerGraphQLResolvers(resolvers, routes.HealthAPI, routes.Autodiscover); err != nil {
		return err
	}
	if users != nil {
		if err := users.RegisterGraphQLResolvers(registry, resolvers); err != nil {
			return fmt.Errorf("register GraphQL API resolvers: %w", err)
		}
	}
	endpoint := apiBase + "/server/graphql"
	routes.GraphQLAPI, err = graphql.NewHandler(graphql.Options{
		Schema: schema, Resolvers: resolvers, EndpointPath: endpoint,
		SwaggerUIPath: "/server/docs/swagger", Title: info.Title,
		EndpointURL: func(req *http.Request) string {
			return s.URLVars.BuildURL(req, s.URLVars.BaseURLPrefix(req)+endpoint)
		},
		URLPath: func(req *http.Request, path string) string { return s.URLVars.BaseURLPrefix(req) + path },
	})
	if err != nil {
		return fmt.Errorf("build GraphQL endpoint: %w", err)
	}
	routes.GraphQLUI, err = graphql.NewUIHandler(graphql.Options{
		Schema: schema, Resolvers: resolvers, EndpointPath: endpoint,
		SwaggerUIPath: "/server/docs/swagger", Title: info.Title,
		EndpointURL: func(req *http.Request) string {
			return s.URLVars.BuildURL(req, s.URLVars.BaseURLPrefix(req)+endpoint)
		},
		URLPath: func(req *http.Request, path string) string { return s.URLVars.BaseURLPrefix(req) + path },
	})
	if err != nil {
		return fmt.Errorf("build GraphiQL page: %w", err)
	}
	return nil
}

func authProviderCondition(cfg *config.Config, condition string) bool {
	if cfg == nil {
		return false
	}
	var family config.AuthProviderFamily
	switch condition {
	case "auth.oidc.has_enabled_provider":
		family = cfg.Server.Auth.OIDC
	case "auth.ldap.has_enabled_provider":
		family = cfg.Server.Auth.LDAP
	case "auth.saml.has_enabled_provider":
		family = cfg.Server.Auth.SAML
	default:
		return true
	}
	if !family.Enabled {
		return false
	}
	for _, provider := range family.Providers {
		enabled, configured := provider["enabled"].(bool)
		if (!configured || enabled) && authProviderConfigured(condition, provider) {
			return true
		}
	}
	return false
}

func authProviderConfigured(condition string, provider map[string]any) bool {
	value := func(key string) string {
		text, _ := provider[key].(string)
		return strings.TrimSpace(text)
	}
	switch condition {
	case "auth.oidc.has_enabled_provider":
		return value("issuer") != "" && value("client_id") != "" && value("client_secret") != ""
	case "auth.ldap.has_enabled_provider":
		return value("name") != "" && value("server") != "" && value("base_dn") != "" && value("user_filter") != "" && (value("bind_dn") == "" || value("bind_password") != "")
	case "auth.saml.has_enabled_provider":
		return value("sp_entity_id") != "" && value("acs_url") != "" && (value("idp_metadata_url") != "" || value("idp_metadata_xml") != "")
	default:
		return true
	}
}

func registerServerGraphQLResolvers(resolvers *graphql.Resolvers, healthAPI, autodiscover http.Handler) error {
	for name, endpoint := range map[string]http.Handler{"health": healthAPI, "autodiscover": autodiscover} {
		if endpoint == nil {
			continue
		}
		if err := resolvers.Register(name, func(ctx context.Context, _ map[string]any) (any, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			endpoint.ServeHTTP(response, req)
			var payload map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				return nil, apierror.Wrap(apierror.CodeServerError, err)
			}
			if _, isEnvelope := payload["ok"]; !isEnvelope {
				return payload, nil
			}
			encoded, err := json.Marshal(payload)
			if err != nil {
				return nil, apierror.Wrap(apierror.CodeServerError, err)
			}
			var envelope apierror.Response
			if err := json.Unmarshal(encoded, &envelope); err != nil {
				return nil, apierror.Wrap(apierror.CodeServerError, err)
			}
			if response.Code < http.StatusOK || response.Code >= http.StatusMultipleChoices || !envelope.OK {
				code := envelope.Error
				if code == "" {
					code = apierror.CodeServerError
				}
				apiErr := apierror.New(code)
				apiErr.HTTPStatusCode = response.Code
				if envelope.Message != "" {
					apiErr.Message = envelope.Message
				}
				return nil, apiErr
			}
			return envelope.Data, nil
		}); err != nil {
			return fmt.Errorf("register GraphQL resolver %s: %w", name, err)
		}
	}
	return nil
}

func (s *Server) prepareRateLimitCounters() {
	if s.rateLimitMemory != nil {
		return
	}
	s.rateLimitMemory = middleware.NewMemoryStore()
	if s.ServerDB == nil {
		return
	}
	s.rateLimitSQL = middleware.NewSQLStore(s.ServerDB.DB, 0)

	windows := middleware.RateLimitWindows(s.Config.Server.RateLimit)
	maxWindow := time.Duration(0)
	for _, window := range windows {
		if window > maxWindow {
			maxWindow = window
		}
	}
	now := time.Now().UTC()
	counters, err := s.rateLimitSQL.LoadCounters(rateLimitCounterCutoff(now, maxWindow))
	if err != nil {
		if !s.rateLimitFallback.Swap(true) {
			s.Log.Warnf("Rate limit counters could not be restored; using local counters: %v", err)
		}
	} else {
		s.rateLimitMemory.Restore(counters, windows, now)
	}

	flushCtx, cancel := context.WithCancel(context.Background())
	s.rateLimitFlushCancel = cancel
	s.rateLimitFlushWG.Add(1)
	go func() {
		defer s.rateLimitFlushWG.Done()
		ticker := time.NewTicker(rateLimitFlushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-flushCtx.Done():
				return
			case <-ticker.C:
				if err := s.flushRateLimitCounters(); err != nil && !s.rateLimitFallback.Swap(true) {
					s.Log.Warnf("Rate limit counters could not be flushed; retaining local counters: %v", err)
				}
			}
		}
	}()
}

func (s *Server) flushRateLimitCounters() error {
	if s.rateLimitSQL == nil || s.rateLimitMemory == nil {
		return nil
	}
	windows := middleware.RateLimitWindows(s.Config.Server.RateLimit)
	maxWindow := time.Duration(0)
	for _, window := range windows {
		if window > maxWindow {
			maxWindow = window
		}
	}
	cutoff := rateLimitCounterCutoff(time.Now().UTC(), maxWindow)
	counters := s.rateLimitMemory.Snapshot()
	if err := s.rateLimitSQL.FlushCounters(counters, cutoff); err != nil {
		return err
	}
	s.rateLimitMemory.Purge(cutoff)
	s.rateLimitFallback.Store(false)
	return nil
}

func rateLimitCounterCutoff(now time.Time, maxWindow time.Duration) time.Time {
	if maxWindow <= 0 {
		return now
	}
	return now.Add(-maxWindow).Truncate(maxWindow)
}

func (s *Server) stopRateLimitCounters() error {
	if s.rateLimitSQL == nil {
		return nil
	}
	if s.rateLimitFlushCancel != nil {
		s.rateLimitFlushCancel()
		s.rateLimitFlushCancel = nil
		s.rateLimitFlushWG.Wait()
	}
	err := s.flushRateLimitCounters()
	s.rateLimitSQL = nil
	return err
}

// newResolver builds the URL variable resolver from AI.md PART 8. It is
// shared: the middleware chain keys the rate limiter and the access log
// on its client-address resolution, and the certificate manager takes
// its FQDN from the same place, so the whole process agrees on who the
// client is and what this server is called.
func (s *Server) newResolver(learnedScheme string) *urlvars.Resolver {
	return urlvars.New(urlvars.Options{
		Listen:             s.Config.Server.Listen,
		Port:               s.Config.Server.Port,
		BaseURL:            s.Config.Server.BaseURL,
		PublicOrigin:       s.Config.Server.PublicOrigin,
		LearnedProxyScheme: learnedScheme,
		OnTrustedOrigin:    s.queueLearnedOrigin,
		HTTPSServing:       s.Config.HTTPSPort() > 0,
		HTTPSPort:          s.Config.HTTPSPort(),
		TrustedProxies:     s.Config.Server.TrustedProxies,
		OnionAddress:       s.Config.Server.Tor.OnionAddress,
		Mode:               s.Mode.Mode,
		ProjectName:        paths.ProjectName(),
		Logf:               s.Log.Infof,
		Warnf:              s.Log.Warnf,
	})
}

// middleware composes the PART 12 chain around the router. The two
// stages the defaults cannot fill in are supplied here because only the
// startup sequence holds them: the rate limiter's window store lives in
// server.db, and the access log writes through the configured logger.
// The Regular User handler supplies the third: it is the only component
// that can turn a credential into an identity, and without it the Auth
// stage authenticates nothing and every handler guards itself.
func (s *Server) middleware(users *handler.Handler) func(http.Handler) http.Handler {
	opts := middleware.DefaultOptions(s.Config, s.URLVars, s.allowlistLookup)
	opts.CSRF.Secrets = func() []security.Secret {
		return middleware.CSRFSecrets(s.ServerDB, time.Now())
	}
	if users != nil {
		opts.CSRF.RenderFailure = users.RenderCSRFFailure
	}
	opts.CSRF.OnFailure = func(request *http.Request, reason string) {
		ip := middleware.ClientIPFunc(s.URLVars)(request)
		s.Log.Security("security.csrf_failure", slog.String("ip", ip), slog.String("endpoint", request.URL.Path), slog.String("reason", reason))
	}
	opts.Headers.Debug = s.Mode.Debug
	opts.LoginAttempts.Begin = s.beginLoginAttempt
	opts.LoginAttempts.Throttle = s.loginAttemptThrottle
	opts.LoginAttempts.OnError = func(err error) {
		s.Log.Warnf("Login attempt detector unavailable: %v", err)
	}
	if s.ipBlockLookup != nil {
		opts.Blocklist.PersistentIPBlocked = func(ip string) bool {
			return s.Config.Server.Security.IPBlock.Enabled && s.ipBlockLookup.Contains(ip)
		}
	}
	opts.RateLimit.Store = s.rateLimitMemory
	opts.RateLimit.FallbackStore = s.rateLimitMemory
	if counter, ok := s.healthCache.(cache.WindowCounter); ok {
		opts.RateLimit.Store = middleware.NewCacheRateLimitStore(counter)
	}
	opts.RateLimit.CurrentConfig = func() config.RateLimit { return s.Config.Server.RateLimit }
	opts.RateLimit.OnError = func(_ *http.Request, err error) {
		s.Log.Warnf("Rate limit store unavailable; enforcing local counters: %v", err)
	}
	opts.RateLimit.OnFallback = s.rateLimitFallback.Store
	opts.FileUploadLimit.Store = opts.RateLimit.Store
	opts.FileUploadLimit.Fallback = s.rateLimitMemory
	opts.FileUploadLimit.CurrentLimit = s.Config.UploadLimit
	opts.FileUploadLimit.ClientIP = opts.ClientIP
	opts.FileUploadLimit.OnError = func(_ *http.Request, err error) {
		s.Log.Warnf("File upload rate limit store unavailable; enforcing local counters: %v", err)
	}
	opts.FileUploadLimit.OnFallback = s.rateLimitFallback.Store
	opts.Logging.Sink = s.Log.Access
	opts.GeoIP.Lookup = s.geoIPLookup()
	opts.GeoIP.Blocked = s.geoIPBlocked()
	opts.GeoIP.PolicyBlocked = s.geoIPPolicyBlocked()
	opts.GeoIP.OnPolicyHit = s.queueHTTPPolicyHit
	opts.Blocklist.OnPolicyHit = s.queueHTTPPolicyHit
	if s.Blocklists != nil {
		opts.Blocklist.CurrentSettings = func() middleware.BlocklistRuntimeSettings {
			settings := s.Config.Server.Security.Blocklists
			return middleware.BlocklistRuntimeSettings{
				Enabled: settings.Enabled, Action: settings.Action,
				RejectMessage: settings.RejectMessage, LogBlocked: settings.LogBlocked,
			}
		}
		opts.Blocklist.Contains = func(ip string) bool {
			current := s.Blocklists.Current()
			return current != nil && current.MatchIP(ip)
		}
		opts.Blocklist.MatchDomain = func(target string) bool {
			current := s.Blocklists.Current()
			return current != nil && current.MatchDomain(target)
		}
		opts.Blocklist.OnBlocked = s.Blocklists.RecordBlocked
		opts.Blocklist.Logf = func(ip, path string) {
			s.Log.Warnf("Request blocked by blocklist client_ip=%s path=%q", ip, path)
		}
	}

	if users != nil {
		verifier := handler.NewVerifier(users.Service(), users.SessionCookieName())
		if adminSvc, ok := s.adminNotifier.(*admin.Service); ok {
			verifier.SetAdminService(adminSvc)
		}
		opts.Auth.Verifier = verifier
		opts.Auth.IsPublicPath = users.IsPublicPath
		opts.Auth.AllowContextIdentity = true
	}

	chain := middleware.New(opts)
	chain = middleware.Chain(func(next http.Handler) http.Handler {
		return middleware.RequestTimeout("standard", func() middleware.RequestTimeoutPolicy {
			limits := s.Config.Limit
			return middleware.RequestTimeoutPolicy{
				Read: limits.Timeout.Read.Duration(), Write: limits.Timeout.Write.Duration(), Stall: config.DefaultTransferStallTimeout,
			}
		}, next)
	}, chain)
	var customDomain middleware.Middleware
	if users != nil {
		mainDomains := middleware.SplitDomains(config.Domain())
		mainDomains = append(mainDomains, s.Config.Server.FQDN)
		if s.URLVars != nil {
			mainDomains = append(mainDomains, s.URLVars.StartupFQDN())
		}
		if origin, err := url.Parse(s.Config.Server.PublicOrigin); err == nil && origin.Hostname() != "" {
			mainDomains = append(mainDomains, origin.Hostname())
		}
		redirectFallback := s.Config.Server.PublicOrigin
		if redirectFallback == "" && s.URLVars != nil {
			if hostname := s.URLVars.StartupFQDN(); hostname != "" {
				redirectFallback = "https://" + hostname
			}
		}
		applicationDomains := append([]string(nil), mainDomains...)
		for _, domain := range applicationDomains {
			for _, prefix := range []string{"www", "cve", "data", "whoami", "rdap", "ddns", "ns1", "ns2"} {
				mainDomains = append(mainDomains, prefix+"."+domain)
			}
		}
		customDomain = middleware.CustomDomain(middleware.CustomDomainOptions{
			MainDomains: mainDomains,
			Gateway:     users.CustomDomainGateway(),
			PurposeHandlers: map[string]http.Handler{
				model.PurposeDDNS: users.CustomDomainDDNSHandler(s.URLVars),
				model.PurposeRedirect: redirect.NewHandler(users.Service().Store(), redirect.Options{
					ServiceDomains: []string{"redirect." + strings.TrimSuffix(s.Config.Server.FQDN, "."), s.Config.Server.FQDN},
					DefaultURL:     redirectFallback,
				}),
				model.PurposeParking: users.CustomDomainParkingHandler(),
			},
			ProtectedPrefixes: []string{
				s.Config.AdminBasePath(),
				s.Config.APIBasePath() + s.Config.AdminBasePath(),
			},
			Resolve: func(ctx context.Context, host string) (model.Domain, bool, error) {
				domain, err := users.Service().ResolveDomainRequest(ctx, host)
				if errors.Is(err, service.ErrNotFound) {
					return domain, false, nil
				}
				return domain, err == nil, err
			},
		})
	}
	if users != nil {
		users.SetMCPDispatchMiddleware(chain)
	}
	metricsChain := metrics.Middleware(s.Metrics, s.Config.Metrics.DurationBuckets, s.Config.Metrics.SizeBuckets)
	return func(next http.Handler) http.Handler {
		wrapped := next
		if s.UsersDB != nil {
			wrapped = handler.DDNSParkingMiddleware(s.Config, store.New(s.UsersDB))(wrapped)
		}
		if customDomain != nil {
			wrapped = customDomain(wrapped)
		}
		wrapped = chain(wrapped)
		maintenance := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.clusterJoinMaintenance.Load() {
				path := r.URL.Path
				identityPath := s.Config.APIBasePath() + "/server/cluster/identity"
				if path == "/server/healthz" || path == "/healthz" || path == "/api/healthz" || path == "/api/healthz.txt" || strings.HasPrefix(path, "/api/v") && (strings.HasSuffix(path, "/server/healthz") || strings.HasSuffix(path, "/server/healthz.txt")) || path == identityPath {
					wrapped.ServeHTTP(w, r)
					return
				}
				w.Header().Set("Retry-After", "5")
				w.Header().Set("X-Maintenance-Mode", "true")
				w.Header().Set("X-Maintenance-Reason", "cluster_join")
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = apierror.WriteJSON(w, apierror.Response{OK: false, Error: apierror.CodeMaintenance,
					Message: "Server is in maintenance mode while joining its configured cluster",
					Details: map[string]any{"reason": "cluster_join"}})
				return
			}
			if !s.databaseMaintenance.Load() || r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
				wrapped.ServeHTTP(w, r)
				return
			}
			retryInterval := s.Config.Server.Maintenance.SelfHealing.RetryInterval.Duration()
			retrySeconds := int(retryInterval / time.Second)
			if retryInterval%time.Second != 0 {
				retrySeconds++
			}
			if retrySeconds < 1 {
				retrySeconds = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(retrySeconds))
			w.Header().Set("X-Maintenance-Mode", "true")
			w.Header().Set("X-Maintenance-Reason", "database_connection")
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = apierror.WriteJSON(w, apierror.Response{
				OK:      false,
				Error:   apierror.CodeMaintenance,
				Message: "Server is in maintenance mode due to: Database connection failed",
				Details: map[string]any{"reason": "database_connection", "self_healing": true},
			})
		})
		return withBuildHeaders(s.Config, metricsChain(maintenance))
	}
}

// userRoutes places the Regular User surfaces in the router's route
// table. A disabled subsystem contributes no entries at all.
func userRoutes(users *handler.Handler) server.Routes {
	if users == nil {
		return server.Routes{}
	}
	return server.Routes{
		Index:            users.Index(),
		Users:            users.Web(),
		UsersPrefixes:    users.WebPrefixes(),
		UsersAPI:         users.API(),
		UsersAPIPrefixes: users.APIPrefixes(),
		MCP:              users.MCP(),
	}
}

// mergeAdminRoutes adds the admin panel (PART 17) to an existing route
// table. A disabled panel (no databases open) contributes no entries.
func mergeAdminRoutes(routes server.Routes, panel *admin.Handler, tlsManager *ssl.Manager) server.Routes {
	if panel != nil {
		routes.Admin = panel.Web()
		routes.AdminAPI = panel.API(tlsManager)
	}
	return routes
}

// mergeMetricsRoute adds the PART 21 metrics surface to an existing
// route table. s.Metrics is always non-nil by the time startHTTP runs
// (startMetrics is Step 16, ahead of Step 18), so this only decides
// which per-service token gates each request.
func (s *Server) mergeMetricsRoute(routes server.Routes) server.Routes {
	metricsHandler := metrics.NewHandler(s.Metrics, paths.ProjectName(), s.Config.Server.ApplicationName,
		func() config.MetricsAuth { return s.Config.Metrics.Auth })
	metricsHandler.SetLokiStatus(s.Log.LokiStatus)
	routes.Metrics = metricsHandler
	return routes
}

// openTLS builds the certificate manager when the configuration asks for
// an HTTPS listener, and runs the PART 15 four-tier lookup once so that
// a certificate already on disk is serving from the first handshake.
//
// A misconfiguration — an unparsable TLS version, an unknown challenge
// type, a hostname Let's Encrypt cannot issue for — fails startup,
// because the operator asked for something that can never work. A merely
// absent certificate does not: with Let's Encrypt enabled the listener
// binds anyway and issuance runs once the plaintext listener is up to
// answer the challenge, and without it the server keeps serving over
// HTTP instead of refusing to start at all.
func (s *Server) openTLS() error {
	challenge, challengeErr := ssl.ParseChallenge(s.Config.Server.SSL.LetsEncrypt.Challenge)
	if challengeErr == nil && (challenge == ssl.ChallengeDNS01 || s.Config.Server.SSL.LetsEncrypt.DNSProvider != "") {
		if _, err := ssl.NewDNSProvider(s.Config.Server.SSL.LetsEncrypt.DNSProvider, s.Config.Server.SSL.LetsEncrypt.DNSCredentials); err != nil {
			return err
		}
	}
	if s.Config.HTTPSPort() <= 0 && !s.Config.DNS.DoT.Enabled && !s.Config.DNS.DoQ.Enabled {
		return nil
	}

	var warnf func(string, ...any)
	if s.Log != nil {
		warnf = s.Log.Warnf
	}
	_, fqdn, _ := s.URLVars.URLVars(nil)
	if fqdn == "" {
		registerTLSCertificateHealth(nil, warnf)
		return nil
	}
	manager, err := ssl.New(s.Config.Server.SSL, s.Paths.SSL, fqdn)
	if err != nil {
		return err
	}
	registerTLSCertificateHealth(manager, warnf)
	manager.SetDNSCredentialSuccessHandler(func(at time.Time) {
		if err := database.SetDNSValidatedAt(context.Background(), s.ServerDB, at); err != nil {
			s.Log.Errorf("Could not persist DNS-01 credential validation time: %v", err)
		}
	})
	cert, err := manager.Load()
	switch {
	case err == nil:
		s.Log.Infof("Certificate for %s loaded from %s, valid until %s",
			cert.FQDN, cert.Dir, cert.NotAfter.Format(time.RFC3339))
	case manager.ACMEEnabled():
		s.Log.Warnf("No usable certificate for %s yet: %v", fqdn, err)
	default:
		s.Log.Warnf("HTTPS is disabled for this run: %v", err)
		return nil
	}

	s.SSL = manager
	return nil
}

// tlsProvider returns the certificate provider for the HTTPS listener.
// It exists so a disabled TLS setup hands the server a nil interface
// rather than a non-nil interface holding a nil manager, which would
// bind an HTTPS listener that panics on its first handshake.
func (s *Server) tlsProvider() server.TLSProvider {
	if s.SSL == nil {
		return nil
	}
	return s.SSL
}

// issueCertificate requests the first Let's Encrypt certificate when the
// PART 15 lookup found none. It runs in the background because it talks
// to the CA, which answers over the network and can be slow or down, and
// because HTTP-01 is answered by the listener that is only serving once
// startHTTP has returned. Startup never blocks on a certificate; the
// HTTPS listener simply refuses handshakes until one exists.
func (s *Server) issueCertificate(ctx context.Context) {
	if s.SSL == nil || !s.SSL.ACMEEnabled() || s.SSL.Current() != nil {
		return
	}

	issueCtx, cancel := context.WithCancel(ctx)
	s.acmeCancel = cancel

	s.acmeWG.Add(1)
	go func() {
		defer s.acmeWG.Done()

		fqdn := s.SSL.FQDN()
		s.Log.Infof("Requesting a certificate for %s over %s", fqdn, s.SSL.Challenge())

		cert, err := s.SSL.Issue(issueCtx)
		if err != nil {
			s.Log.Errorf("Requesting a certificate for %s: %v", fqdn, err)
			return
		}
		s.Log.Infof("Certificate for %s issued, valid until %s",
			cert.FQDN, cert.NotAfter.Format(time.RFC3339))
	}()
}

// stopHTTP takes the listeners down and waits for any in-flight ACME
// issuance to unwind. It is the first step of shutdown so that no new
// request is accepted while the databases behind it are closing.
func (s *Server) stopHTTP() error {
	if s.acmeCancel != nil {
		s.acmeCancel()
		s.acmeCancel = nil
	}
	s.acmeWG.Wait()

	if s.HTTP == nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), httpShutdownTimeout)
	defer cancel()

	err := s.HTTP.Shutdown(ctx)
	s.HTTP = nil
	return err
}

// healthProbe returns the cached PART 13 snapshot with its live request count.
func (s *Server) healthProbe(context.Context) server.HealthSnapshot {
	s.healthSnapshotMu.RLock()
	snapshot := s.healthSnapshot
	s.healthSnapshotMu.RUnlock()
	if s.Metrics != nil {
		snapshot.Stats.ActiveConns = int(s.Metrics.ActiveRequests())
	}
	return snapshot
}

func (s *Server) flushHealthRequestStats(ctx context.Context) (database.HealthRequestStats, error) {
	if s.ServerDB == nil || s.Metrics == nil {
		return database.HealthRequestStats{}, nil
	}
	s.healthRequestFlushMu.Lock()
	defer s.healthRequestFlushMu.Unlock()

	delta := s.Metrics.PendingHealthRequests()
	buckets := make([]database.HealthRequestBucket, 0, len(delta.Buckets))
	for _, bucket := range delta.Buckets {
		buckets = append(buckets, database.HealthRequestBucket{Hour: bucket.Hour, Requests: bucket.Requests})
	}
	if err := database.FlushHealthRequestStats(ctx, s.ServerDB, delta.Total, buckets, time.Now().UTC()); err != nil {
		return database.HealthRequestStats{}, err
	}
	s.Metrics.AcknowledgeHealthRequests(delta)
	return database.ReadHealthRequestStats(ctx, s.ServerDB, time.Now().UTC())
}

// refreshHealthSnapshot collects the live half of the PART 13 health document.
//
// Only the subsystems this sequence has actually started are reported.
// A check left empty means the component that owns it is not part of
// this build yet, and health.Overall skips it rather than counting a
// component that does not exist as a failure.
func (s *Server) refreshHealthSnapshot(ctx context.Context) {
	s.refreshHealthSnapshotState(ctx, s.databaseMaintenance.Load())
}

func (s *Server) refreshHealthSnapshotState(ctx context.Context, inMaintenance bool) {
	if s.agentHealth != nil {
		_ = s.agentHealth.refresh(ctx)
	}
	restartReasons := s.Config.PendingRestartSettings()
	snapshot := server.HealthSnapshot{
		Timestamp: time.Now().UTC(),
		Uptime:    format.CompactUptime(s.Started),
		State: health.State{
			ShuttingDown:    s.shuttingDown,
			Maintenance:     inMaintenance,
			PendingRestart:  len(restartReasons) > 0,
			DegradedReasons: credentialHealthReasons(s.Config),
		},
		Reasons: restartReasons,
		Checks: health.ChecksInfo{
			Database: health.Check(s.databasesReachable(ctx)),
			Disk:     health.Check(s.diskHealthy()),
		},
		Features: health.FeaturesInfo{
			Tor:           health.TorInfo{State: "disabled", Status: "disabled"},
			I2P:           health.I2PInfo{State: "disabled", Status: "disabled", Provider: "none"},
			MultiUser:     s.Config.Server.Users.Enabled,
			Organizations: s.Config.Server.Users.Enabled && s.Config.Server.Orgs.Enabled,
			CustomDomains: s.Config.Server.Users.Enabled && s.Config.Server.Orgs.Enabled,
			Authoritative: s.DNS != nil,
			DoT:           s.DoT != nil,
			DoH:           s.DNSQuery != nil && s.SSL != nil && s.Config.HTTPSPort() > 0,
			DoQ:           s.DoQ != nil,
			Filtering:     s.Blocklists != nil && s.Config.Server.Security.Blocklists.Enabled,
		},
	}
	if s.ServerDB != nil && s.Metrics != nil {
		stats, err := s.flushHealthRequestStats(ctx)
		if err != nil {
			if s.Log != nil {
				s.Log.Warnf("Health request statistics could not be refreshed: %v", err)
			}
		} else {
			snapshot.Stats.RequestsTotal = stats.Total
			snapshot.Stats.Requests24h = stats.Requests24
		}
	}
	if s.DNSQuery != nil {
		snapshot.Stats.QueriesTotal = s.DNSQuery.QueriesTotal()
		snapshot.Stats.Queries24h = s.DNSQuery.QueriesLast24Hours(time.Now().UTC())
	}
	if s.Blocklists != nil {
		snapshot.Stats.Blocked24h = int64(s.Blocklists.BlockedToday())
	}
	s.refreshDNSHealth(ctx, &snapshot)
	if s.DNSResolver != nil {
		configured, healthy := s.DNSResolver.ForwardersHealthy()
		if configured {
			snapshot.Checks.Forwarders = health.Check(healthy)
		}
	}
	cacheHealthy := s.probeHealthCache(ctx)
	snapshot.Stats.CacheHitRatio = cache.HitRatio()
	snapshot.Features.Cache.Fallback = s.rateLimitFallback.Load() || s.healthCacheUnavailable.Load()
	snapshot.Checks.Cache = health.Check(cacheHealthy && !s.rateLimitFallback.Load())
	snapshot.Checks.Scheduler = health.Check(s.scheduler != nil && s.scheduler.Healthy(time.Now()))
	if inMaintenance {
		snapshot.Maintenance = s.maintenanceHealth()
	}
	if s.Config.DNS.Enabled {
		snapshot.Checks.DNSListener = health.Check(s.DNS != nil)
	}
	tor, i2p, torState, i2pState := s.overlaySnapshot()
	snapshot.Features.Tor.State = torState
	snapshot.Features.Tor.Status = overlayHealthStatus(torState)
	if tor != nil {
		snapshot.Features.Tor.Enabled = true
		snapshot.Checks.Tor = overlayHealthCheck(torState)
		if service := tor.Service(); service != nil && torState == "running" {
			if address := service.OnionAddress(); address != "" {
				snapshot.Features.Tor.Running = true
				snapshot.Features.Tor.Hostname = publicOverlayHostname(s.Config.Server.Tor.PublishAddress, address)
			}
		} else if torState == "running" {
			snapshot.Features.Tor.State = "error"
			snapshot.Features.Tor.Status = "unavailable"
			snapshot.Checks.Tor = health.CheckError
		}
	}
	snapshot.Features.I2P.State = i2pState
	snapshot.Features.I2P.Status = overlayHealthStatus(i2pState)
	if i2p != nil {
		snapshot.Features.I2P.Enabled = true
		snapshot.Features.I2P.Provider = i2p.Provider().String()
		snapshot.Checks.I2P = overlayHealthCheck(i2pState)
		if service := i2p.Service(); service != nil && i2pState == "running" {
			if address := service.EepsiteAddress(); address != "" {
				snapshot.Features.I2P.Running = true
				snapshot.Features.I2P.Hostname = publicOverlayHostname(s.Config.Server.I2P.PublishAddress, address)
			}
		} else if i2pState == "running" {
			snapshot.Features.I2P.State = "error"
			snapshot.Features.I2P.Status = "unavailable"
			snapshot.Checks.I2P = health.CheckError
		}
	}
	health.RefreshRegistered()
	s.healthSnapshotMu.Lock()
	s.healthSnapshot = snapshot
	s.healthSnapshotMu.Unlock()
}

func publicOverlayHostname(expose bool, address string) string {
	if !expose {
		return ""
	}
	return address
}

func (s *Server) refreshDNSHealth(ctx context.Context, snapshot *server.HealthSnapshot) {
	if s.UsersDB == nil {
		snapshot.Checks.Zones = health.CheckError
		return
	}

	var zones, records int64
	zoneCtx, cancelZone := context.WithTimeout(ctx, databaseProbeTimeout)
	err := s.UsersDB.QueryRowContext(zoneCtx, `SELECT COUNT(*) FROM zones WHERE status = 'active'`).Scan(&zones)
	cancelZone()
	if err != nil {
		snapshot.Checks.Zones = health.CheckError
		return
	}
	recordCtx, cancelRecords := context.WithTimeout(ctx, databaseProbeTimeout)
	err = s.UsersDB.QueryRowContext(recordCtx, `SELECT COUNT(*) FROM records r JOIN zones z ON z.id = r.zone_id WHERE z.status = 'active'`).Scan(&records)
	cancelRecords()
	if err != nil {
		snapshot.Checks.Zones = health.CheckError
		return
	}
	snapshot.Checks.Zones = health.CheckOK
	snapshot.Stats.ZonesTotal = zones
	snapshot.Stats.RecordsTotal = records
}

// diskHealthy verifies that the data volume accepts a small write and has
// the minimum free space required by the PART 13 core health contract.
func (s *Server) diskHealthy() bool {
	probe, err := os.CreateTemp(s.Paths.Data, ".health-probe-*")
	if err != nil {
		return false
	}
	_, writeErr := probe.Write([]byte("health"))
	closeErr := probe.Close()
	removeErr := os.Remove(probe.Name())
	if writeErr != nil || closeErr != nil || removeErr != nil {
		return false
	}
	_, free, err := backup.DiskUsage(s.Paths.Data)
	return err == nil && free >= 64*1024*1024
}

func overlayHealthStatus(state string) string {
	switch state {
	case "starting", "building":
		return "starting"
	case "running":
		return "healthy"
	case "error":
		return "unavailable"
	default:
		return "disabled"
	}
}

func overlayHealthCheck(state string) string {
	if state == "error" {
		return health.CheckError
	}
	return health.CheckOK
}

// databasesReachable queries both stores with independent deadlines.
func (s *Server) databasesReachable(ctx context.Context) bool {
	return s.databaseProbeError(ctx) == nil
}

// listenURLs returns the URLs the banner and the startup log announce.
// They come from the bound listeners rather than the configuration, so a
// port the kernel chose (config port 0) is reported as the port clients
// must actually use.
func (s *Server) listenURLs() []string {
	if s.HTTP != nil {
		if urls := s.HTTP.URLs(); len(urls) > 0 {
			return urls
		}
	}
	return []string{fmt.Sprintf("http://%s:%d", s.Config.Server.Listen, s.Config.Server.Port)}
}
