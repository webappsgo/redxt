// Package server implements the HTTP surface defined in AI.md PART 14
// (API STRUCTURE) and binds the listeners described in AI.md PART 15
// (SSL/TLS & LET'S ENCRYPT).
//
// The package owns listener lifecycle and routing only. Certificates
// come from src/ssl, the middleware chain comes from src/server/
// middleware, and the documentation surfaces come from src/swagger and
// src/graphql; every one of them is injected through Options so this
// package never reaches into a subsystem it does not own.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/ssl"
	"github.com/webappsgo/redxt/src/urlvars"
)

// Logger is the subset of the project logger this package needs. The
// concrete logger lives in src/logging; depending on the interface keeps
// the HTTP layer testable without a log file on disk.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// TLSProvider supplies the certificate material for the HTTPS listener.
// It is implemented by src/ssl and injected so that this package holds
// no certificate policy of its own.
type TLSProvider interface {
	// TLSConfig returns the configuration for the HTTPS listener,
	// including the certificate callback that lets a renewed
	// certificate take effect without restarting the process.
	TLSConfig() *tls.Config
	// HTTP01Handler returns the handler that answers HTTP-01 challenges,
	// mounted on the plaintext listener under the ACME challenge prefix.
	// It answers 404 for every path that is not a challenge in flight,
	// so it is safe to mount whatever challenge type is configured.
	HTTP01Handler() http.Handler
}

// Options describes everything the HTTP surface needs to run.
type Options struct {
	// Config is the loaded server.yml document.
	Config *config.Config
	// URLVars is the shared request-origin resolver used by URLs emitted in
	// robots.txt, the sitemap and syndication feeds.
	URLVars *urlvars.Resolver
	// Paths carries the resolved filesystem locations.
	Paths paths.Paths
	// Log receives listener lifecycle messages.
	Log Logger
	// Mode is the resolved application mode, reported by health.
	Mode string
	// Debug reports whether the debug flag is on. AI.md PART 11 keys
	// the dev_only sanitization stage on this flag, never on the mode.
	Debug bool
	// Middleware wraps the router. It is the composed chain from
	// src/server/middleware; a nil value serves the router unwrapped.
	Middleware func(http.Handler) http.Handler
	// TLS supplies certificates. A nil value disables the HTTPS
	// listener regardless of the configured ports.
	TLS TLSProvider
	// Routes carries the handler set the router mounts.
	Routes Routes
	// HealthProbe collects the live half of the health document. The
	// startup sequence supplies it because it owns the databases, the
	// scheduler, and the listeners the checks inspect.
	HealthProbe HealthProbe
	// LearnedHosts returns public hostnames observed through trusted
	// reverse proxies. They are appended after the request origin and
	// configured DOMAIN origins in /api/autodiscover.
	LearnedHosts func() []string
	// OverlayAddresses returns addresses for overlays that are currently
	// running. Autodiscover publishes them only when the matching expose
	// setting is enabled.
	OverlayAddresses func() (onion, i2p string)
	// TrustedProxy reports whether a remote address is a trusted
	// reverse proxy, which gates every X-Forwarded-* header. A nil
	// value trusts nothing.
	TrustedProxy func(remoteAddr string) bool
	// VerifyBinaryToken verifies a Bearer token, optionally requiring an
	// exact token scope such as "agent" for binary downloads.
	VerifyBinaryToken func(context.Context, string, string) bool
	// VerifyOrgAgentBinaryToken verifies that the bearer token is an
	// agent-scoped credential owned by the organization named in the route.
	VerifyOrgAgentBinaryToken func(context.Context, string, string) bool
	// BinaryDownloadAudit records successful CLI release downloads.
	BinaryDownloadAudit func(string, map[string]any)
	// ClientIP resolves the request address using trusted-proxy rules.
	ClientIP func(*http.Request) string
	// Started is the process start time, used to report uptime.
	Started time.Time
	// PreboundHTTP and PreboundHTTPS carry privileged sockets bound before
	// startup drops root privileges. Nil listeners are bound by Start.
	PreboundHTTP  net.Listener
	PreboundHTTPS net.Listener
	// PreboundHTTP3 carries the UDP socket bound for HTTP/3 before startup
	// drops root privileges. Nil is bound by Start.
	PreboundHTTP3 net.PacketConn
}

// trustsProxy reports whether the request arrived from a trusted
// reverse proxy, and therefore whether its X-Forwarded-* headers may be
// believed.
func (o Options) trustsProxy(r *http.Request) bool {
	if o.TrustedProxy == nil || r == nil {
		return false
	}
	return o.TrustedProxy(r.RemoteAddr)
}

// Server owns the plaintext and TLS listeners and the shared router.
type Server struct {
	cfg           *config.Config
	log           Logger
	tls           TLSProvider
	http          *http.Server
	https         *http.Server
	http3         *http3.Server
	httpBroker    *swappableListener
	httpsBroker   *swappableListener
	preboundHTTP  net.Listener
	preboundHTTPS net.Listener
	preboundHTTP3 net.PacketConn

	// listeners are bound in Start and closed by the http.Server
	// instances during Shutdown.
	httpLn  net.Listener
	httpsLn net.Listener
	http3Ln net.PacketConn

	// serveErr carries the first non-graceful listener failure.
	serveErr chan error

	// wg tracks the goroutines running Serve.
	wg sync.WaitGroup

	// handler is the fully composed router, kept so ServeExtra can put the
	// same request pipeline behind an overlay-network listener.
	handler http.Handler

	// extra holds the servers ServeExtra started, so Shutdown can drain
	// them alongside the clearnet listeners.
	extra []*extraHTTPServer

	// mu guards urls, which Start fills in once the listeners are bound,
	// and extra, which ServeExtra appends to after startup.
	mu                sync.Mutex
	lifecycleMu       sync.Mutex
	urls              []string
	activeConnections atomic.Int64
}

type extraHTTPServer struct {
	server *http.Server
	broker *swappableListener
	label  string
}

// New builds the server and its router without binding any port.
func New(o Options) (*Server, error) {
	if o.Config == nil {
		return nil, errors.New("server: a configuration is required")
	}
	if o.Log == nil {
		return nil, errors.New("server: a logger is required")
	}
	if o.Started.IsZero() {
		o.Started = time.Now()
	}

	router := NewRouter(o)

	handler := seoHeaders(o.Config, router)
	if o.Middleware != nil {
		handler = seoHeaders(o.Config, o.Middleware(router))
	}
	handler = headResponse(handler)
	if port := o.Config.HTTPSPort(); port > 0 && o.TLS != nil {
		handler = http3AltSvcHandler(handler, port, o.URLVars, o.OverlayAddresses)
	}

	limits := o.Config.Limit
	s := &Server{
		cfg:           o.Config,
		log:           o.Log,
		tls:           o.TLS,
		handler:       handler,
		serveErr:      make(chan error, 4),
		preboundHTTP:  o.PreboundHTTP,
		preboundHTTPS: o.PreboundHTTPS,
		preboundHTTP3: o.PreboundHTTP3,
	}
	build := func() *http.Server {
		return &http.Server{
			Handler:           handler,
			ConnState:         s.trackConnection,
			ReadTimeout:       time.Duration(limits.ReadTimeout),
			ReadHeaderTimeout: time.Duration(limits.ReadTimeout),
			WriteTimeout:      time.Duration(limits.WriteTimeout),
			IdleTimeout:       time.Duration(limits.IdleTimeout),
			MaxHeaderBytes:    http.DefaultMaxHeaderBytes,
		}
	}

	if port := o.Config.HTTPPort(); port > 0 {
		s.http = build()
		s.http.Addr = net.JoinHostPort(o.Config.Server.Listen, strconv.Itoa(port))
	}
	if port := o.Config.HTTPSPort(); port > 0 && o.TLS != nil {
		s.https = build()
		s.https.Addr = net.JoinHostPort(o.Config.Server.Listen, strconv.Itoa(port))
		s.https.TLSConfig = o.TLS.TLSConfig()
		s.http3 = &http3.Server{
			Handler:        handler,
			TLSConfig:      s.https.TLSConfig,
			IdleTimeout:    s.https.IdleTimeout,
			MaxHeaderBytes: s.https.MaxHeaderBytes,
		}
	}

	if s.http == nil && s.https == nil {
		return nil, errors.New("server: no listener is configured")
	}

	return s, nil
}

func http3AltSvcHandler(next http.Handler, port int, resolver *urlvars.Resolver,
	overlayAddresses func() (onion, i2p string)) http.Handler {
	if next == nil || port < 1 || resolver == nil {
		return next
	}
	altSvc := fmt.Sprintf(`h3=":%d"; ma=2592000`, port)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto, resolvedHost, _ := resolver.URLVars(r)
		isOverlay := false
		if overlayAddresses != nil {
			onion, i2p := overlayAddresses()
			isOverlay = sameHTTPHost(r.Host, onion) || sameHTTPHost(r.Host, i2p) ||
				sameHTTPHost(resolvedHost, onion) || sameHTTPHost(resolvedHost, i2p)
		}
		if proto == urlvars.ProtoHTTPS && !isOverlay {
			w.Header().Set("Alt-Svc", altSvc)
		}
		next.ServeHTTP(w, r)
	})
}

func sameHTTPHost(host, candidate string) bool {
	normalize := func(value string) string {
		value = strings.TrimSpace(value)
		if parsed, err := url.Parse(value); err == nil && parsed.Host != "" {
			value = parsed.Host
		}
		if hostname, _, err := net.SplitHostPort(value); err == nil {
			value = hostname
		}
		return strings.ToLower(strings.TrimSuffix(strings.Trim(value, "[]"), "."))
	}
	left, right := normalize(host), normalize(candidate)
	return left != "" && left == right
}

// ActiveConnections reports open TCP connections across the server listeners.
func (s *Server) ActiveConnections() int64 {
	if s == nil {
		return 0
	}
	return s.activeConnections.Load()
}

func (s *Server) trackConnection(_ net.Conn, state http.ConnState) {
	switch state {
	case http.StateNew:
		s.activeConnections.Add(1)
	case http.StateClosed, http.StateHijacked:
		s.activeConnections.Add(-1)
	}
}

func (s *Server) reportServeError(err error) {
	select {
	case s.serveErr <- err:
	default:
	}
}

// Start binds every configured listener and serves in the background.
// Binding happens synchronously so a port conflict fails startup rather
// than surfacing later as a silent absence of a listener.
func (s *Server) Start(ctx context.Context) error {
	lc := &net.ListenConfig{}

	if s.http != nil {
		if s.preboundHTTP != nil {
			s.httpLn = s.preboundHTTP
		} else {
			ln, err := lc.Listen(ctx, "tcp", s.http.Addr)
			if err != nil {
				return fmt.Errorf("server: binding %s: %w", s.http.Addr, err)
			}
			s.httpLn = ln
		}
	}

	if s.https != nil {
		if s.preboundHTTPS != nil {
			s.httpsLn = s.preboundHTTPS
		} else {
			ln, err := lc.Listen(ctx, "tcp", s.https.Addr)
			if err != nil {
				if s.httpLn != nil {
					_ = s.httpLn.Close()
					s.httpLn = nil
				}
				return fmt.Errorf("server: binding %s: %w", s.https.Addr, err)
			}
			s.httpsLn = ln
		}
	}

	if s.http3 != nil {
		if s.preboundHTTP3 != nil {
			s.http3Ln = s.preboundHTTP3
		} else {
			listener, err := lc.ListenPacket(ctx, "udp", s.https.Addr)
			if err != nil {
				if s.httpsLn != nil {
					_ = s.httpsLn.Close()
					s.httpsLn = nil
				}
				if s.httpLn != nil {
					_ = s.httpLn.Close()
					s.httpLn = nil
				}
				return fmt.Errorf("server: binding HTTP/3 %s: %w", s.https.Addr, err)
			}
			s.http3Ln = listener
		}
	}

	s.mu.Lock()
	s.urls = s.buildURLs()
	s.mu.Unlock()

	if s.httpLn != nil {
		// The server and listener are captured rather than read from the
		// receiver, so a shutdown that lands before this goroutine is
		// scheduled cannot leave it dereferencing a cleared field.
		srv, raw := s.http, s.httpLn
		broker, generation := newSwappableListener(raw, s.reportServeError)
		s.httpBroker = broker
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if err := srv.Serve(generation); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, errListenerGenerationClosed) {
				s.reportServeError(err)
			}
		}()
		s.log.Infof("HTTP listener bound on %s", s.httpLn.Addr())
	}

	if s.httpsLn != nil {
		srv, raw := s.https, s.httpsLn
		broker, generation := newSwappableListener(raw, s.reportServeError)
		s.httpsBroker = broker
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			// The certificates come from the TLS config's callback, so
			// ServeTLS is called without file arguments.
			if err := srv.ServeTLS(generation, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, errListenerGenerationClosed) {
				s.reportServeError(err)
			}
		}()
		s.log.Infof("HTTPS listener bound on %s", s.httpsLn.Addr())
	}

	if s.http3Ln != nil {
		srv, raw := s.http3, s.http3Ln
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if err := srv.Serve(raw); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.reportServeError(err)
			}
		}()
		s.log.Infof("HTTP/3 listener bound on %s", raw.LocalAddr())
	}

	return nil
}

// ReloadTimeouts replaces each active HTTP server while preserving its bound
// operating-system listener. Existing requests drain on the prior generation.
func (s *Server) ReloadTimeouts() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	hasExtra := len(s.extra) > 0
	s.mu.Unlock()
	if s.httpBroker == nil && s.httpsBroker == nil && !hasExtra {
		return nil
	}
	limits := s.cfg.Limit
	if s.httpBroker != nil {
		old := s.http
		generation := s.httpBroker.swap()
		next := s.httpServer(limits)
		s.http = next
		s.serveGeneration(next, generation, false)
		if err := old.Shutdown(context.Background()); err != nil {
			return fmt.Errorf("server: draining previous HTTP server: %w", err)
		}
	}
	if s.httpsBroker != nil {
		old := s.https
		generation := s.httpsBroker.swap()
		next := s.httpServer(limits)
		next.TLSConfig = s.tls.TLSConfig()
		s.https = next
		s.serveGeneration(next, generation, true)
		if err := old.Shutdown(context.Background()); err != nil {
			return fmt.Errorf("server: draining previous HTTPS server: %w", err)
		}
	}
	s.mu.Lock()
	extra := append([]*extraHTTPServer(nil), s.extra...)
	s.mu.Unlock()
	for _, current := range extra {
		old := current.server
		generation := current.broker.swap()
		next := s.httpServer(limits)
		current.server = next
		s.serveGeneration(next, generation, false)
		if err := old.Shutdown(context.Background()); err != nil {
			return fmt.Errorf("server: draining previous %s server: %w", current.label, err)
		}
	}
	return nil
}

func (s *Server) httpServer(limits config.LimitSettings) *http.Server {
	return &http.Server{
		Handler:           s.handler,
		ConnState:         s.trackConnection,
		ReadTimeout:       time.Duration(limits.ReadTimeout),
		ReadHeaderTimeout: time.Duration(limits.ReadTimeout),
		WriteTimeout:      time.Duration(limits.WriteTimeout),
		IdleTimeout:       time.Duration(limits.IdleTimeout),
		MaxHeaderBytes:    http.DefaultMaxHeaderBytes,
	}
}

func (s *Server) serveGeneration(srv *http.Server, ln net.Listener, tlsEnabled bool) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		var err error
		if tlsEnabled {
			err = srv.ServeTLS(ln, "", "")
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, errListenerGenerationClosed) {
			s.reportServeError(err)
		}
	}()
}

// ServeExtra serves the same router on a listener the caller already
// bound. It exists for the AI.md PART 32 overlay networks: the Tor
// hidden service and the I2P eepsite each forward to a dedicated
// loopback listener whose wrapping (PROXY protocol, for Tor) belongs to
// the overlay package, not here. Shutdown drains these alongside the
// clearnet listeners.
//
// A failure is reported on Err like any other listener failure, using a
// non-blocking send so an overlay listener dying after the channel is
// already full can never strand its goroutine.
func (s *Server) ServeExtra(ln net.Listener, label string) {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	srv := s.httpServer(s.cfg.Limit)
	broker, generation := newSwappableListener(ln, s.reportServeError)

	s.mu.Lock()
	s.extra = append(s.extra, &extraHTTPServer{server: srv, broker: broker, label: label})
	s.mu.Unlock()
	s.serveGeneration(srv, generation, false)
	s.log.Infof("%s listener bound on %s", label, ln.Addr())
}

// Err returns the channel carrying the first non-graceful listener
// failure. A caller selecting on it learns that a listener died without
// having to poll.
func (s *Server) Err() <-chan error {
	return s.serveErr
}

// Shutdown stops both listeners gracefully, giving in-flight requests
// the context's deadline to finish.
func (s *Server) Shutdown(ctx context.Context) error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	var errs []error

	// The overlay listeners go first: a Tor or I2P client must stop being
	// served before the clearnet side starts tearing down.
	s.mu.Lock()
	extra := s.extra
	s.extra = nil
	s.mu.Unlock()
	for _, current := range extra {
		errs = append(errs, current.broker.close())
		errs = append(errs, current.server.Shutdown(ctx))
	}
	if s.httpsBroker != nil {
		errs = append(errs, s.httpsBroker.close())
		s.httpsBroker = nil
	}
	if s.http3 != nil {
		errs = append(errs, s.http3.Shutdown(ctx))
		if s.http3Ln != nil {
			errs = append(errs, s.http3Ln.Close())
		}
		s.http3 = nil
	}
	if s.httpBroker != nil {
		errs = append(errs, s.httpBroker.close())
		s.httpBroker = nil
	}

	if s.https != nil {
		errs = append(errs, s.https.Shutdown(ctx))
		s.https = nil
	}
	if s.http != nil {
		errs = append(errs, s.http.Shutdown(ctx))
		s.http = nil
	}

	s.wg.Wait()
	s.httpLn = nil
	s.httpsLn = nil
	s.http3Ln = nil

	return errors.Join(errs...)
}

// URLs returns the externally meaningful URLs of the bound listeners,
// with the default ports stripped per the AI.md PART 15 display rules.
func (s *Server) URLs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.urls...)
}

// CheckReadiness verifies that at least one listener is bound and that the
// local health route responds successfully through the composed handler.
func (s *Server) CheckReadiness(ctx context.Context) error {
	if s == nil || s.handler == nil || (s.httpLn == nil && s.httpsLn == nil) {
		return errors.New("server: listeners are not ready")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/server/healthz", nil)
	if err != nil {
		return errors.New("server: build local readiness request")
	}
	response := httptest.NewRecorder()
	s.handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		return fmt.Errorf("server: local readiness check returned HTTP %d", response.Code)
	}
	return nil
}

// buildURLs renders one URL per bound listener.
func (s *Server) buildURLs() []string {
	host := displayHost(s.cfg.Server.Listen)

	var urls []string
	if s.httpLn != nil {
		urls = append(urls, ssl.FormatURL(host, listenerPort(s.httpLn), false))
	}
	if s.httpsLn != nil {
		urls = append(urls, ssl.FormatURL(host, listenerPort(s.httpsLn), true))
	}
	return urls
}

// displayHost turns a listen address into the host half of an
// advertised URL. A wildcard address is meaningless to a client, so it
// becomes localhost, and an IPv6 literal is bracketed because the PART
// 15 formatter takes the host verbatim.
func displayHost(listen string) string {
	switch listen {
	case "", "0.0.0.0", "::", "[::]", "*":
		return "localhost"
	}
	if strings.Contains(listen, ":") && !strings.HasPrefix(listen, "[") {
		return "[" + listen + "]"
	}
	return listen
}

// listenerPort reports the port a bound listener actually got, which
// differs from the configured value when the config asked for port 0.
func listenerPort(ln net.Listener) int {
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		return addr.Port
	}
	return 0
}
