// Package handler serves the HTTP surface for AI.md PART 34 (Multi-User),
// PART 35 (Organizations), and PART 36 (Custom Domains).
//
// It translates requests into service calls and results into responses,
// and it makes no policy decisions of its own: every question about
// whether an action is allowed is answered one layer down, in the
// service, so the REST surface and the server-rendered pages can never
// disagree about who may do what.
package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/cve"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/paths"
	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/notificationws"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/swagger"
	"github.com/webappsgo/redxt/src/urlvars"
)

// maxBodyBytes bounds a request body. A profile or an organization form
// is a few kilobytes; anything larger is either a mistake or an attempt
// to make the server allocate on a caller's behalf.
const maxBodyBytes = 1 << 20

// Options configures a Handler.
type Options struct {
	CacheDir string
	DataDir  string
	CVE      *cve.Updater
	// Service is the PART 34-36 policy layer.
	Service *service.Service
	// Config is the live configuration, read per request so a runtime
	// change to registration mode or admin path takes effect at once.
	Config *config.Config
	// Templates renders the server-side pages. Nil disables the web
	// surface and leaves the REST surface working.
	Templates *template.Set
	// ClientIP resolves the caller's address under the PART 12
	// trusted-proxy rules. Nil falls back to the transport peer, which is
	// the correct answer for a server that is not behind a proxy.
	ClientIP func(*http.Request) string
	// TransferLimiter shares per-client upload, download, and stream caps.
	TransferLimiter *middleware.TransferLimiter
	// AdminService backs the PART 17 admin sign-in check the shared
	// /server/auth/login form also performs. Nil disables admin sign-in
	// on this surface, leaving the rest of the web surface working.
	AdminService *admin.Service
	// OverlayAddresses returns addresses for overlays that are currently
	// running, so public help never advertises an inactive service.
	OverlayAddresses func() (onion, i2p string)
	// IsHTTPS resolves the effective request scheme using trusted proxy
	// configuration, for secure cookie attributes and privacy disclosures.
	IsHTTPS func(*http.Request) bool
	// ResolveOrigin returns the trusted public scheme and host for absolute links.
	ResolveOrigin func(*http.Request) (string, string)
	// URLVars shares the server's live URL resolver when available.
	URLVars *urlvars.Resolver
	// PrivacyAudit records consent and privacy-signal decisions in the
	// append-only server audit log. Nil disables persistence in tests.
	PrivacyAudit func(context.Context, PrivacyAuditRecord) error
	// SecurityID derives and validates public security-report links without
	// exposing the installation secret to the HTTP layer.
	SecurityID        func(context.Context, string, time.Time) (string, int64, bool, error)
	SecurityThanks    func(context.Context) ([]SecurityThanksEntry, error)
	SecuritySubmit    func(context.Context, SecurityReportInput) (string, bool, bool, error)
	SecurityStatus    func(context.Context, string, string, bool) (SecurityStatus, error)
	ContactMAC        func(context.Context, string, string) (string, bool, error)
	CaptchaIssue      func(context.Context) (string, string, error)
	CaptchaVerify     func(context.Context, string, string) (bool, error)
	ContactDeliver    func(context.Context, string, string, string, string, string) error
	SecurityIDInvalid func(context.Context, string, string, string) error
	SecurityEvent     func(context.Context, string, map[string]any) error
	SecurityPGP       func(context.Context) (string, string, error)
}

// Handler serves both the REST and the server-rendered surfaces.
type Handler struct {
	brandingCacheDir      string
	brandingDataDir       string
	dataDir               string
	cve                   *cve.Updater
	publicStore           *store.Store
	svc                   *service.Service
	config                *config.Config
	transferLimiter       *middleware.TransferLimiter
	templates             *template.Set
	clientIP              func(*http.Request) string
	admin                 *admin.Service
	overlayAddresses      func() (onion, i2p string)
	isHTTPS               func(*http.Request) bool
	resolveOrigin         func(*http.Request) (string, string)
	publicURLs            *urlvars.Resolver
	privacyAudit          func(context.Context, PrivacyAuditRecord) error
	securityID            func(context.Context, string, time.Time) (string, int64, bool, error)
	securityThanks        func(context.Context) ([]SecurityThanksEntry, error)
	securitySubmit        func(context.Context, SecurityReportInput) (string, bool, bool, error)
	securityStatus        func(context.Context, string, string, bool) (SecurityStatus, error)
	contactMAC            func(context.Context, string, string) (string, bool, error)
	captchaIssue          func(context.Context) (string, string, error)
	captchaVerify         func(context.Context, string, string) (bool, error)
	contactDeliver        func(context.Context, string, string, string, string, string) error
	securityIDInvalid     func(context.Context, string, string, string) error
	securityEvent         func(context.Context, string, map[string]any) error
	securityPGP           func(context.Context) (string, string, error)
	mcpDispatch           func(http.Handler) http.Handler
	mcpRegistry           *swagger.Registry
	mcpAdminAPI           http.Handler
	mcpServerAPIs         map[string]http.Handler
	routeRegistry         *redxtserver.RouteRegistry
	notificationWS        *notificationws.Manager
	tokenViewsMu          sync.Mutex
	tokenViews            map[int64]tokenViewSecret
	userAgentTokenViewsMu sync.Mutex
	userAgentTokenViews   map[int64]userAgentTokenViewSecret
	contactMu             sync.Mutex
	contactNonces         map[string]time.Time
	contactRates          map[string][]time.Time
	contactStrikes        map[string][]time.Time
	contactBans           map[string]time.Time
	contactDuplicates     map[string]time.Time
	samlClientsMu         sync.RWMutex
	samlClients           map[string]samlClientCache
	ldapClientsMu         sync.RWMutex
	ldapClients           map[string]ldapClientCache
}

// SetRouteRegistry attaches the process-wide HTTP route inventory.
func (h *Handler) SetRouteRegistry(registry *redxtserver.RouteRegistry) {
	if h != nil {
		h.routeRegistry = registry
	}
}

// SetMCPDispatchMiddleware installs the server middleware chain used when
// MCP dispatches a registered operation in process.
func (h *Handler) SetMCPDispatchMiddleware(middleware func(http.Handler) http.Handler) {
	if h != nil {
		h.mcpDispatch = middleware
	}
}

// SetMCPOperationRegistry supplies shared API definitions and the existing
// server/admin handlers used to expose eligible operations through MCP.
func (h *Handler) SetMCPOperationRegistry(registry *swagger.Registry, adminAPI http.Handler, serverAPIs map[string]http.Handler) {
	if h != nil {
		h.mcpRegistry = registry
		h.mcpAdminAPI = adminAPI
		h.mcpServerAPIs = serverAPIs
	}
}

// New returns a Handler.
func New(opts Options) (*Handler, error) {
	if opts.Service == nil {
		return nil, errors.New("handler: service is required")
	}
	if opts.Config == nil {
		return nil, errors.New("handler: config is required")
	}
	resolve := opts.ClientIP
	if resolve == nil {
		resolve = remoteHost
	}
	publicURLs := opts.URLVars
	if publicURLs == nil {
		publicURLs = urlvars.New(urlvars.Options{
			Listen: opts.Config.Server.Listen, Port: opts.Config.Server.Port,
			PublicOrigin: opts.Config.Server.PublicOrigin,
			HTTPSServing: opts.Config.HTTPSPort() > 0, HTTPSPort: opts.Config.HTTPSPort(),
			BaseURL: opts.Config.Server.BaseURL, TrustedProxies: opts.Config.Server.TrustedProxies,
			OnionAddress: opts.Config.Server.Tor.OnionAddress,
			Mode:         mode.Mode(opts.Config.Server.Mode), ProjectName: paths.ProjectName(),
			SkipPublicIPDetection: opts.ResolveOrigin != nil,
		})
	}

	transferLimiter := opts.TransferLimiter
	if transferLimiter == nil {
		transferLimiter = middleware.NewTransferLimiter()
	}
	handler := &Handler{
		brandingCacheDir:  opts.CacheDir,
		brandingDataDir:   opts.DataDir,
		dataDir:           opts.DataDir,
		cve:               opts.CVE,
		svc:               opts.Service,
		config:            opts.Config,
		routeRegistry:     redxtserver.NewRouteRegistry(nil, nil),
		transferLimiter:   transferLimiter,
		templates:         opts.Templates,
		clientIP:          resolve,
		admin:             opts.AdminService,
		overlayAddresses:  opts.OverlayAddresses,
		isHTTPS:           opts.IsHTTPS,
		resolveOrigin:     opts.ResolveOrigin,
		publicURLs:        publicURLs,
		privacyAudit:      opts.PrivacyAudit,
		securityID:        opts.SecurityID,
		securityThanks:    opts.SecurityThanks,
		securitySubmit:    opts.SecuritySubmit,
		securityStatus:    opts.SecurityStatus,
		contactMAC:        opts.ContactMAC,
		captchaIssue:      opts.CaptchaIssue,
		captchaVerify:     opts.CaptchaVerify,
		contactDeliver:    opts.ContactDeliver,
		securityIDInvalid: opts.SecurityIDInvalid,
		securityEvent:     opts.SecurityEvent,
		securityPGP:       opts.SecurityPGP,
		notificationWS:    notificationws.NewManager(),
		tokenViews:        make(map[int64]tokenViewSecret),
		contactNonces:     make(map[string]time.Time),
		contactRates:      make(map[string][]time.Time),
		contactStrikes:    make(map[string][]time.Time),
		contactBans:       make(map[string]time.Time),
		contactDuplicates: make(map[string]time.Time),
		samlClients:       make(map[string]samlClientCache),
		ldapClients:       make(map[string]ldapClientCache),
	}
	handler.initializeSAMLClients()
	handler.initializeLDAPClients()
	handler.initializeOIDCProviders()
	return handler, nil
}

// SetOverlayAddresses installs the live overlay provider after startup
// has composed the handler and before it begins serving requests.
func (h *Handler) SetOverlayAddresses(provider func() (onion, i2p string)) {
	h.overlayAddresses = provider
}

// remoteHost returns the transport peer's address without its port.
func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// apiBase returns the versioned API prefix, for example /api/v1.
func (h *Handler) apiBase() string {
	return h.config.APIBasePath()
}

// sessionCookie returns the end-user session cookie name.
func (h *Handler) sessionCookie() string {
	name := h.config.Server.Session.User.CookieName
	if name == "" {
		name = "user_session"
	}
	return name
}

// SessionCookieName is the cookie a Regular User session is carried in.
// The authentication stage needs the same answer this handler uses, so
// both read it from here rather than from the configuration twice.
func (h *Handler) SessionCookieName() string {
	return h.sessionCookie()
}

// Service returns the policy layer behind the handler, which the
// credential verifier needs in order to resolve sessions and tokens.
func (h *Handler) Service() *service.Service {
	return h.svc
}

// setSession writes the session cookie.
//
// The cookie is HttpOnly so script cannot read it, SameSite so a
// cross-site form cannot ride it, and Secure whenever the request itself
// arrived over TLS.
func (h *Handler) setSession(w http.ResponseWriter, r *http.Request, token string) {
	sess := h.config.Server.Session
	maxAge := int(sess.User.MaxAge.Duration().Seconds())
	if maxAge <= 0 {
		maxAge = int(h.config.Server.Users.Auth.SessionDuration.Duration().Seconds())
	}

	http.SetCookie(w, &http.Cookie{
		Name:     h.sessionCookie(),
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: sess.HTTPOnly,
		Secure:   h.cookieSecure(sess.Secure, r),
		SameSite: sameSite(sess.SameSite),
	})
}

// clearSession removes the session cookie.
func (h *Handler) clearSession(w http.ResponseWriter, r *http.Request) {
	sess := h.config.Server.Session
	http.SetCookie(w, &http.Cookie{
		Name:     h.sessionCookie(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: sess.HTTPOnly,
		Secure:   h.cookieSecure(sess.Secure, r),
		SameSite: sameSite(sess.SameSite),
	})
}

func (h *Handler) cookieSecure(setting string, r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(setting)) {
	case "true":
		return true
	case "false":
		return false
	default:
		if h != nil && h.isHTTPS != nil {
			return h.isHTTPS(r)
		}
		return r != nil && r.TLS != nil
	}
}

// sameSite maps the configured name onto the cookie attribute, defaulting
// to Strict.
func sameSite(name string) http.SameSite {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "lax":
		return http.SameSiteLaxMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteStrictMode
	}
}

// sessionToken returns the raw session value the request carried.
func (h *Handler) sessionToken(r *http.Request) string {
	cookie, err := r.Cookie(h.sessionCookie())
	if err != nil {
		return ""
	}
	return cookie.Value
}

// caller is the identity behind a request, resolved from what the Auth
// middleware attached.
type caller struct {
	UserID    int64
	Binding   string
	SessionID string
	// Token is set when the request authenticated with an API token
	// rather than a session, which some actions refuse.
	Token bool
	// Pending is set when the session has not answered its second factor
	// yet. Such a caller reaches the challenge route and nothing else.
	Pending bool
}

// currentUser resolves the Regular User behind a request.
//
// It reads the identity the Auth stage attached rather than re-verifying
// the credential, so a request is authenticated exactly once, and it
// accepts only a Regular User: a Server Admin credential is a different
// account space and must not reach an end-user route.
func currentUser(r *http.Request) (caller, bool) {
	info, ok := middleware.AuthFromContext(r.Context())
	if !ok {
		return caller{}, false
	}
	if info.Kind != middleware.SubjectUser && info.Kind != middleware.SubjectService {
		return caller{}, false
	}
	id, err := strconv.ParseInt(info.Subject, 10, 64)
	if err != nil || id <= 0 {
		return caller{}, false
	}
	return caller{
		UserID:    id,
		Binding:   info.CredentialBinding,
		SessionID: info.SessionID,
		Token:     info.SessionID == "",
		Pending:   info.HasScope(ScopeTwoFactorPending),
	}, true
}

// viewerID returns the caller's user id, or zero for an anonymous
// request. It is what the public profile routes use, because they answer
// for both.
func viewerID(r *http.Request) int64 {
	if c, ok := currentUser(r); ok {
		return c.UserID
	}
	return 0
}

// contentType returns the request's media type without its parameters.
func contentType(r *http.Request) string {
	value := r.Header.Get("Content-Type")
	if i := strings.IndexByte(value, ';'); i >= 0 {
		value = value[:i]
	}
	return strings.ToLower(strings.TrimSpace(value))
}

// isForm reports whether the request carried an HTML form body.
//
// Both encodings are accepted on the same route so that the no-JS form
// path and the API client path share one handler, which is what keeps
// the two surfaces from drifting apart in behavior.
func isForm(r *http.Request) bool {
	switch contentType(r) {
	case "application/x-www-form-urlencoded", "multipart/form-data":
		return true
	default:
		return false
	}
}

// parseForm reads a bounded form body.
func parseForm(r *http.Request) error {
	r.Body = http.MaxBytesReader(nil, r.Body, maxBodyBytes)
	return r.ParseForm()
}

// decodeJSON reads a bounded JSON body into v.
//
// Unknown fields are rejected rather than ignored, so a caller that
// misspells a field learns about it instead of silently having the old
// value kept.
func decodeJSON(r *http.Request, v any) error {
	defer func() { _ = r.Body.Close() }()

	dec := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// bind fills v from the request body, whichever encoding it used.
//
// A form request is reported back to the caller so it can read the
// fields it expects by name; a JSON request is decoded into v directly.
func bind(r *http.Request, v any) (bool, error) {
	if isForm(r) {
		return true, parseForm(r)
	}
	return false, decodeJSON(r, v)
}

// formValue returns a trimmed form field.
func formValue(r *http.Request, name string) string {
	return strings.TrimSpace(r.PostFormValue(name))
}

// formBool reports whether a checkbox was submitted. An absent checkbox
// is false, which is how HTML forms report an unchecked box.
func formBool(r *http.Request, name string) bool {
	switch strings.ToLower(formValue(r, name)) {
	case "", "0", "false", "off", "no":
		return false
	default:
		return true
	}
}

// pathID reads a numeric path segment.
func pathID(r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// sendOK writes a successful JSON response in the PART 14 envelope.
func sendOK(w http.ResponseWriter, data any) {
	_ = apierror.SendOK(w, data)
}

// sendErr writes a service error in the PART 14 envelope.
func sendErr(w http.ResponseWriter, err error) {
	setAccountLockRetryAfter(w, err)
	_ = apierror.SendError(w, translate(err))
}

// setAccountLockRetryAfter exposes a temporary account lock's remaining
// wait as HTTP metadata, keeping retry timing out of the canonical body.
func setAccountLockRetryAfter(w http.ResponseWriter, err error) {
	var locked *service.AccountLockedError
	if !errors.As(err, &locked) || locked.Permanent || locked.RetryAfter <= 0 {
		return
	}
	seconds := int64((locked.RetryAfter + time.Second - 1) / time.Second)
	w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
}

// translate maps a service error onto the PART 14 error envelope.
//
// An unrecognized error becomes a plain server error with no detail: the
// internal message may name a table, a driver, or a path, and PART 9
// forbids any of that reaching a client.
func translate(err error) *apierror.Error {
	var ownership *service.OrgOwnershipTransferError
	if errors.As(err, &ownership) {
		return apierror.New(apierror.CodeOrgOwnershipTransferRequired).
			WithDetails(map[string]any{"owned_orgs": ownership.Slugs})
	}

	var verify *service.VerificationError
	if errors.As(err, &verify) {
		return apierror.New(apierror.CodeValidationFailed).
			WithDetails(map[string]any{
				"code":   verify.Code,
				"domain": verify.Domain,
			})
	}

	switch {
	case errors.Is(err, service.ErrValidation):
		return apierror.Newf(apierror.CodeValidationFailed, "%s", err.Error())
	case errors.Is(err, service.ErrInvalidCredentials):
		return apierror.New(apierror.CodeUnauthorized)
	case errors.Is(err, service.ErrAccountLocked):
		return apierror.New(apierror.CodeAccountLocked)
	case errors.Is(err, service.ErrTwoFactorRequired):
		return apierror.New(apierror.CodeTwoFactorRequired)
	case errors.Is(err, service.ErrDomainLimit):
		return apierror.New(apierror.CodeDomainLimit)
	case errors.Is(err, service.ErrForbidden), errors.Is(err, service.ErrQuotaExceeded):
		return apierror.New(apierror.CodeForbidden)
	case errors.Is(err, service.ErrNotFound):
		return apierror.New(apierror.CodeNotFound)
	case errors.Is(err, service.ErrConflict):
		return apierror.New(apierror.CodeConflict)
	case errors.Is(err, service.ErrDisabled):
		return apierror.New(apierror.CodeNotFound)
	default:
		return apierror.Wrap(apierror.CodeServerError, err)
	}
}
