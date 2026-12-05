package startup

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/backup"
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
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/handler"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/template"
	"github.com/webappsgo/redxt/src/ssl"
	"github.com/webappsgo/redxt/src/swagger"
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
	s.URLVars = s.newResolver()
	s.refreshHealthSnapshot(ctx)

	if err := s.openTLS(); err != nil {
		return err
	}

	adminSvc := s.openAdminService()
	users, err := s.openUsers(adminSvc)
	if err != nil {
		return err
	}
	if users != nil {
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
	publicSecurity.SetPGPProvider(securityPGPProvider(s.Paths.Config, s.ServerDB))
	publicSecurity.SetOverlayAddresses(s.overlayAddresses)
	adminHandler, err := s.openAdminHandler(adminSvc, users)
	if err != nil {
		return err
	}
	routes := s.mergeMetricsRoute(mergeAdminRoutes(userRoutes(users), adminHandler, s.SSL))
	routes.Autodiscover = server.NewAutodiscoverHandler(server.Options{
		Config: s.Config, URLVars: s.URLVars, Paths: s.Paths,
		LearnedHosts:     s.URLVars.LearnedHosts,
		OverlayAddresses: s.overlayAddresses,
		TrustedProxy:     middleware.TrustedProxyFunc(s.URLVars),
	})
	routes.HealthAPI = server.NewHealthHandler(server.Options{
		Config: s.Config, Mode: string(s.Mode.Mode), Started: s.Started,
		HealthProbe: s.healthProbe, OverlayAddresses: s.overlayAddresses,
	}, httputil.NegotiateAPI)
	routes.SecurityWeb = publicSecurity.SecurityWeb()
	if users == nil {
		routes.SecurityAPI = publicSecurity.SecurityAPI()
	}
	routes.PWA = pwa.NewHandler(pwa.Options{
		Config:         s.Config,
		AppCSS:         handler.PublicStylesheet(),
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
		routes.DNSQuery = dnsservice.NewDoHHandler(s.DNSQuery, func(req *http.Request) bool {
			proto, _, _ := s.URLVars.URLVars(req)
			return proto == urlvars.ProtoHTTPS
		})
	}
	if err := s.addAPIDocumentation(&routes, users); err != nil {
		return err
	}

	s.prepareRateLimitCounters()
	httpServer, err := server.New(server.Options{
		Config:           s.Config,
		URLVars:          s.URLVars,
		Paths:            s.Paths,
		Log:              s.Log,
		Mode:             string(s.Mode.Mode),
		Debug:            s.Mode.Debug,
		Routes:           routes,
		Middleware:       s.middleware(users),
		TLS:              s.tlsProvider(),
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
	if err := s.startDoT(); err != nil {
		return err
	}
	if err := s.startDoQ(); err != nil {
		return err
	}

	s.issueCertificate(ctx)
	return nil
}

func (s *Server) addAPIDocumentation(routes *server.Routes, users *handler.Handler) error {
	registry := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(registry); err != nil {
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

	apiBase := s.Config.APIBasePath()
	info := swagger.DocumentInfo{Title: s.Config.Server.ApplicationName, Version: version.Version(), Description: s.Config.Server.ApplicationTagline}
	specOptions := swagger.Options{
		Registry: registry, Info: info, APIBasePath: apiBase,
		AdminPath: strings.TrimPrefix(s.Config.AdminBasePath(), "/server/"),
		SpecPath:  apiBase + "/server/swagger", GraphQLUIPath: "/server/docs/graphql",
		ServerURL: func(req *http.Request) string {
			return s.URLVars.BuildURL(req, s.URLVars.BaseURLPrefix(req))
		},
		URLPath: func(req *http.Request, path string) string { return s.URLVars.BaseURLPrefix(req) + path },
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
func (s *Server) newResolver() *urlvars.Resolver {
	return urlvars.New(urlvars.Options{
		Listen:         s.Config.Server.Listen,
		Port:           s.Config.Server.Port,
		BaseURL:        s.Config.Server.BaseURL,
		TrustedProxies: s.Config.Server.TrustedProxies,
		OnionAddress:   s.Config.Server.Tor.OnionAddress,
		Mode:           s.Mode.Mode,
		ProjectName:    paths.ProjectName(),
		Logf:           s.Log.Infof,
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
	opts := middleware.DefaultOptions(s.Config, s.URLVars)
	opts.RateLimit.Store = s.rateLimitMemory
	opts.RateLimit.OnError = func(_ *http.Request, err error) {
		s.Log.Warnf("Rate limit store unavailable; enforcing local counters: %v", err)
	}
	opts.RateLimit.OnFallback = s.rateLimitFallback.Store
	opts.Logging.Sink = s.Log.Access
	opts.GeoIP.Lookup = s.geoIPLookup()
	opts.GeoIP.Blocked = s.geoIPBlocked()
	opts.GeoIP.PolicyBlocked = s.geoIPPolicyBlocked()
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
		opts.Auth.Verifier = handler.NewVerifier(users.Service(), users.SessionCookieName())
		opts.Auth.IsPublicPath = users.IsPublicPath
	}

	chain := middleware.New(opts)
	metricsChain := metrics.Middleware(s.Metrics, s.Config.Server.Metrics.DurationBuckets, s.Config.Server.Metrics.SizeBuckets)
	return func(next http.Handler) http.Handler {
		wrapped := chain(next)
		maintenance := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		SitemapPages:     users.PublicSitemapPages(),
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
	routes.Metrics = metrics.NewHandler(s.Metrics, paths.ProjectName(), s.Config.Server.ApplicationName, s.MetricsLoki,
		func() config.MetricsAuth { return s.Config.Server.Metrics.Auth })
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

	_, fqdn, _ := s.URLVars.URLVars(nil)
	manager, err := ssl.New(s.Config.Server.SSL, s.Paths.SSL, fqdn)
	if err != nil {
		return err
	}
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
	snapshot := server.HealthSnapshot{
		Timestamp: time.Now().UTC(),
		Uptime:    format.Uptime(s.Started),
		State: health.State{
			ShuttingDown: s.shuttingDown,
			Maintenance:  s.databaseMaintenance.Load(),
		},
		Checks: health.ChecksInfo{
			Database: health.Check(s.databasesReachable(ctx)),
			Disk:     health.Check(s.diskHealthy()),
		},
		Features: health.FeaturesInfo{
			Tor: health.TorInfo{State: "disabled", Status: "disabled"},
			I2P: health.I2PInfo{State: "disabled", Status: "disabled", Provider: "none"},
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
	s.refreshDNSHealth(ctx, &snapshot)
	cacheHealthy := s.probeHealthCache(ctx)
	snapshot.Features.Cache.Fallback = s.rateLimitFallback.Load() || s.healthCacheUnavailable.Load()
	snapshot.Checks.Cache = health.Check(cacheHealthy && !s.rateLimitFallback.Load())
	snapshot.Checks.Scheduler = health.Check(s.scheduler != nil && s.scheduler.Healthy(time.Now()))
	if snapshot.State.Maintenance {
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
				snapshot.Features.Tor.Hostname = address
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
		snapshot.Checks.I2P = overlayHealthCheck(i2pState)
		if service := i2p.Service(); service != nil && i2pState == "running" {
			snapshot.Features.I2P.Provider = service.Provider().String()
			if address := service.EepsiteAddress(); address != "" {
				snapshot.Features.I2P.Running = true
				snapshot.Features.I2P.Hostname = address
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
	if s.ServerDB == nil || s.UsersDB == nil {
		return false
	}
	for _, db := range []*database.DB{s.ServerDB, s.UsersDB} {
		if db == nil {
			return false
		}
		probeCtx, cancel := context.WithTimeout(ctx, databaseProbeTimeout)
		var value int
		err := db.QueryRowContext(probeCtx, "SELECT 1").Scan(&value)
		cancel()
		if err != nil || value != 1 {
			return false
		}
	}
	return true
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
