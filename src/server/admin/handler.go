// Package admin serves the AI.md PART 17 admin panel: first-run setup,
// the dashboard, scheduler controls, appearance preferences, settings,
// and session logout.
//
// Sign-in itself is not served here. PART 17 requires the admin panel to
// use the same shared /server/auth/login form Regular Users see, with no
// admin-specific hint anywhere on it, so the credential check lives in
// the server/handler package's webLogin alongside the Regular User
// check; this package only issues and reads the resulting cookie.
//
// The package also serves the backup manager through the same authenticated
// server-rendered surface, backed by src/backup.
package admin

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/blocklist"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/overlay"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/notificationws"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
	userservice "github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/ssl"
	"github.com/webappsgo/redxt/src/swagger"
	tftpservice "github.com/webappsgo/redxt/src/tftp"
	"github.com/webappsgo/redxt/src/update"
	"github.com/webappsgo/redxt/src/urlvars"
	"github.com/webappsgo/redxt/src/user"
)

//go:embed admin.css
var adminCSS []byte

//go:embed admin.js
var adminJS []byte

// Options configures a Handler.
type Options struct {
	// CacheDir stores derived branding image variants.
	CacheDir string
	// Service is the PART 17 admin account lifecycle.
	Service *Service
	// RegularUsers provides the account policy and activation flow for PART 34.
	RegularUsers *userservice.Service
	// Backups provides the verified backup lifecycle shown by the admin panel.
	Backups BackupManager
	// Config is the live configuration, read per request so a runtime
	// change to the admin path or cookie settings takes effect at once.
	Config *config.Config
	// GeoIPDatabases returns the installed fixed-source database metadata.
	GeoIPDatabases func() []GeoIPDatabaseState
	// GeoIPPolicyChanged applies a persisted policy to the live lookup service.
	GeoIPPolicyChanged func(config.GeoIP)
	// TFTPPolicyChanged applies a persisted access policy to the live TFTP listener.
	TFTPPolicyChanged func(tftpservice.SourcePolicy)
	// DNSRecursionPolicyChanged applies a persisted recursion ACL to the live DNS handler.
	DNSRecursionPolicyChanged func(config.DNSRecursion)
	// DNSDnstapSettingsChanged applies persisted dnstap settings to the live exporter.
	DNSDnstapSettingsChanged func(config.DNSDnstap)
	// DNSConditionalForwardRulesChanged applies persisted conditional rules to the live resolver.
	DNSConditionalForwardRulesChanged func([]dns.ConditionalForwardRule)
	// DNSClientGroupForwardRulesChanged applies persisted client-group overrides to the live resolver.
	DNSClientGroupForwardRulesChanged func([]dns.ClientGroupForwardRule)
	// Blocklists is the live last-good matcher and source status manager.
	Blocklists *blocklist.Manager
	// ReloadBlocklists republishes source configuration after it is persisted.
	ReloadBlocklists func()
	// RetireBlocklistSource keeps cached rules active after source removal.
	RetireBlocklistSource func(string) error
	// SSLRoot is the private configuration directory for uploaded TLS pairs.
	SSLRoot string
	// LogRoot is the resolved directory containing configured log files.
	LogRoot string
	// Templates renders the server-side pages. Nil disables the panel.
	Templates *template.Set
	// IsRegularUser reports whether the request carries a valid,
	// signed-in Regular User session. It is nil-safe: when unset, no
	// request is ever treated as a Regular User. The admin dashboard
	// uses it to send a signed-in non-admin straight to their own
	// space rather than the shared sign-in form, per the PART 17
	// isolation table.
	IsRegularUser func(*http.Request) bool
	// IsHTTPS resolves the scheme using configured trusted-proxy rules.
	IsHTTPS func(*http.Request) bool
	// ClientIP resolves the peer address using the configured trusted-proxy rules.
	ClientIP func(*http.Request) string
	// TransferLimiter shares transfer caps with the rest of the HTTP server.
	TransferLimiter *middleware.TransferLimiter
	// ResolveOrigin returns the trusted request scheme and canonical origin.
	ResolveOrigin func(*http.Request) (string, string)
	// OverlayAddresses returns the active onion and I2P hostnames.
	OverlayAddresses func() (onion, i2p string)
	// TorManager returns the current Tor manager after overlay startup.
	TorManager func() *overlay.TorManager
	// TorConfigChanged persists and applies the Tor runtime configuration.
	TorConfigChanged func(config.Tor) error
	// I2PManager returns the current I2P manager after overlay startup.
	I2PManager func() *overlay.I2PManager
	// I2PConfigChanged persists and applies the I2P runtime configuration.
	I2PConfigChanged func(config.I2P) error
	// I2PRegenerate queues an I2P destination regeneration and backend rebind.
	I2PRegenerate func() error
	// URLVars shares the server's live URL resolver when available.
	URLVars *urlvars.Resolver
	// AfterRestore queues a verified restore to run after listeners and
	// database handles have been shut down.
	AfterRestore func(func() error) bool
	// Started is the process start time used for the dashboard uptime.
	Started time.Time
	// ServerStatus returns the current public health status for the admin footer.
	ServerStatus func(context.Context) template.AdminServerStatus
	// Scheduler exposes the live scheduler after startup has registered its tasks.
	Scheduler func() *scheduler.Scheduler
	// Audit records security relevant administrative actions.
	Audit func(event, actor string, details map[string]any, success bool)
	// AuditContext records API actions with the transport context.
	AuditContext func(context.Context, string, string, map[string]any, bool)
	// LogSettingsChanged applies persisted logging settings to the active logger.
	LogSettingsChanged func() error
	// FQDN returns the configured runtime server name for defaults and templates.
	FQDN func() string
	// Updates performs the verified PART 23 update check and installation flow.
	Updates UpdateRunner
	// StartedElevated records whether the server process originally started elevated.
	StartedElevated bool
	// RequestRestart queues the supervised restart after an update is staged.
	RequestRestart func() bool
	// BinaryPath is the resolved path of the running server executable.
	BinaryPath string
	// ServiceName is the service identifier used when restarting after installation.
	ServiceName string
	// DataDir is the resolved data directory used for update attempt markers.
	DataDir string
	// ClusterInstanceID is this process's random identity for automated join checks.
	ClusterInstanceID string
	// SecurityDB is the application database holding coordinated disclosure reports.
	SecurityDB *database.DB
	// Allowlist is the live matcher shared with the request middleware.
	Allowlist *middleware.AllowlistLookup
	// IPBlocks is the live persisted block matcher shared with middleware.
	IPBlocks *middleware.IPBlockLookup
	// DecryptSecurityValue opens AES-encrypted disclosure records for an authenticated admin.
	DecryptSecurityValue func(string) (string, error)
	// DecryptSecurityReport opens PGP-encrypted report bodies using the stored installation secret.
	DecryptSecurityReport    func(context.Context, string) (string, error)
	SecurityNotify           func(context.Context, string, string, string, string) error
	SecurityEvent            func(string, map[string]any)
	SecurityPGPMetadata      func(context.Context) (string, time.Time, time.Time, bool, error)
	SecurityPGPPublic        func(context.Context) (string, error)
	GenerateSecurityPGP      func(context.Context, string) error
	RotateSecurityPGP        func(context.Context, string) error
	RepublishSecurityPGP     func(context.Context) error
	ExportSecurityPGP        func(context.Context) (string, error)
	ImportSecurityPGP        func(context.Context, string, string, bool) (bool, error)
	DeleteSecurityPGP        func(context.Context) error
	RotateInstallationSecret func(context.Context, string, string, string) error
	RotateEncryptionKey      func(context.Context, string, string, string) error
	RotateAgentSigningKey    func(context.Context, string) (string, string, int, error)
	RevokeAgentSigningKey    func(context.Context, string, string) (int, error)
	BuildClusterBootstrap    func(context.Context, string, string, string) (security.ClusterBootstrapPayload, error)
	ValidateClusterPublicURL func(context.Context, string) error
}

// Handler serves the admin panel's server-rendered surface.
type Handler struct {
	routeRegistry                     *redxtserver.RouteRegistry
	apiOperations                     *swagger.Registry
	svc                               *Service
	regularUsers                      *userservice.Service
	backups                           BackupManager
	config                            *config.Config
	geoIPDatabases                    func() []GeoIPDatabaseState
	geoIPPolicyChanged                func(config.GeoIP)
	tftpPolicyChanged                 func(tftpservice.SourcePolicy)
	dnsRecursionPolicyChanged         func(config.DNSRecursion)
	dnsDnstapSettingsChanged          func(config.DNSDnstap)
	dnsConditionalForwardRulesChanged func([]dns.ConditionalForwardRule)
	dnsClientGroupForwardRulesChanged func([]dns.ClientGroupForwardRule)
	blocklists                        *blocklist.Manager
	reloadBlocklists                  func()
	retireBlocklistSource             func(string) error
	sslRoot                           string
	logRoot                           string
	templates                         *template.Set
	isRegularUser                     func(*http.Request) bool
	isHTTPS                           func(*http.Request) bool
	clientIP                          func(*http.Request) string
	transferLimiter                   *middleware.TransferLimiter
	resolveOrigin                     func(*http.Request) (string, string)
	overlayAddresses                  func() (onion, i2p string)
	torManager                        func() *overlay.TorManager
	torConfigChanged                  func(config.Tor) error
	i2pManager                        func() *overlay.I2PManager
	i2pConfigChanged                  func(config.I2P) error
	i2pRegenerate                     func() error
	publicURLs                        *urlvars.Resolver
	afterRestore                      func(func() error) bool
	started                           time.Time
	serverStatus                      func(context.Context) template.AdminServerStatus
	scheduler                         func() *scheduler.Scheduler
	audit                             func(event, actor string, details map[string]any, success bool)
	auditContext                      func(context.Context, string, string, map[string]any, bool)
	logSettingsChanged                func() error
	fqdn                              func() string
	updates                           UpdateRunner
	startedElevated                   bool
	requestRestart                    func() bool
	binaryPath                        string
	serviceName                       string
	dataDir                           string
	cacheDir                          string
	securityDB                        *database.DB
	allowlistLookup                   *middleware.AllowlistLookup
	ipBlockLookup                     *middleware.IPBlockLookup
	allowlistMu                       sync.Mutex
	decryptSecurityValue              func(string) (string, error)
	decryptSecurityReport             func(context.Context, string) (string, error)
	securityNotify                    func(context.Context, string, string, string, string) error
	notificationWS                    *notificationws.Manager
	securityEvent                     func(string, map[string]any)
	securityPGPMetadata               func(context.Context) (string, time.Time, time.Time, bool, error)
	securityPGPPublic                 func(context.Context) (string, error)
	wellKnownPreview                  func(*http.Request, string) (contentType, body, source, status string, err error)
	generateSecurityPGP               func(context.Context, string) error
	rotateSecurityPGP                 func(context.Context, string) error
	rotateInstallationSecret          func(context.Context, string, string, string) error
	rotateEncryptionKey               func(context.Context, string, string, string) error
	rotateAgentSigningKey             func(context.Context, string) (string, string, int, error)
	revokeAgentSigningKey             func(context.Context, string, string) (int, error)
	republishSecurityPGP              func(context.Context) error
	exportSecurityPGP                 func(context.Context) (string, error)
	importSecurityPGP                 func(context.Context, string, string, bool) (bool, error)
	deleteSecurityPGP                 func(context.Context) error
	buildClusterBootstrap             func(context.Context, string, string, string) (security.ClusterBootstrapPayload, error)
	validateClusterPublicURL          func(context.Context, string) error
	clusterInstanceID                 string
	recoveryViewsMu                   sync.Mutex
	recoveryViews                     map[int64]adminRecoveryView
	profileTokenViewsMu               sync.Mutex
	profileTokenViews                 map[int64]adminProfileTokenView
}

// SetRouteRegistry attaches the process-wide HTTP route inventory.
func (h *Handler) SetRouteRegistry(registry *redxtserver.RouteRegistry) {
	if h != nil {
		h.routeRegistry = registry
	}
}

// SetAPIOperationRegistry supplies the operation declarations used by both
// admin API documentation and route mounting.
func (h *Handler) SetAPIOperationRegistry(registry *swagger.Registry) {
	if h != nil {
		h.apiOperations = registry
	}
}

func (h *Handler) auditAPI(ctx context.Context, event, actor string, details map[string]any, success bool) {
	if h.auditContext != nil {
		h.auditContext(ctx, event, actor, details, success)
		return
	}
	if h.audit != nil {
		h.audit(event, actor, details, success)
	}
}

// New returns a Handler.
func New(opts Options) (*Handler, error) {
	if opts.Service == nil {
		return nil, errors.New("admin: service is required")
	}
	if opts.Config == nil {
		return nil, errors.New("admin: config is required")
	}
	if opts.Allowlist == nil {
		lookup, err := middleware.NewAllowlistLookup(opts.Config.Server.Security.Allowlist)
		if err != nil {
			return nil, err
		}
		opts.Allowlist = lookup
	}
	if opts.Updates == nil {
		opts.Updates = update.NewClient()
	}
	if opts.TransferLimiter == nil {
		opts.TransferLimiter = middleware.NewTransferLimiter()
	}
	if opts.ValidateClusterPublicURL == nil {
		opts.ValidateClusterPublicURL = validateClusterPublicURL
	}
	clusterInstanceID := strings.TrimSpace(opts.ClusterInstanceID)
	if clusterInstanceID == "" {
		var err error
		clusterInstanceID, err = newClusterInstanceID()
		if err != nil {
			return nil, err
		}
	}
	publicURLs := opts.URLVars
	if publicURLs == nil {
		publicURLs = urlvars.New(urlvars.Options{
			Listen: opts.Config.Server.Listen, Port: opts.Config.Server.Port,
			BaseURL: opts.Config.Server.BaseURL, PublicOrigin: opts.Config.Server.PublicOrigin,
			HTTPSServing: opts.Config.HTTPSPort() > 0, HTTPSPort: opts.Config.HTTPSPort(),
			TrustedProxies: opts.Config.Server.TrustedProxies, OnionAddress: opts.Config.Server.Tor.OnionAddress,
			Mode: mode.Mode(opts.Config.Server.Mode), ProjectName: paths.ProjectName(),
		})
	}
	return &Handler{
		svc:                               opts.Service,
		regularUsers:                      opts.RegularUsers,
		backups:                           opts.Backups,
		config:                            opts.Config,
		geoIPDatabases:                    opts.GeoIPDatabases,
		geoIPPolicyChanged:                opts.GeoIPPolicyChanged,
		tftpPolicyChanged:                 opts.TFTPPolicyChanged,
		dnsRecursionPolicyChanged:         opts.DNSRecursionPolicyChanged,
		dnsDnstapSettingsChanged:          opts.DNSDnstapSettingsChanged,
		dnsConditionalForwardRulesChanged: opts.DNSConditionalForwardRulesChanged,
		dnsClientGroupForwardRulesChanged: opts.DNSClientGroupForwardRulesChanged,
		blocklists:                        opts.Blocklists,
		reloadBlocklists:                  opts.ReloadBlocklists,
		retireBlocklistSource:             opts.RetireBlocklistSource,
		sslRoot:                           opts.SSLRoot,
		logRoot:                           opts.LogRoot,
		templates:                         opts.Templates,
		isRegularUser:                     opts.IsRegularUser,
		isHTTPS:                           opts.IsHTTPS,
		clientIP:                          opts.ClientIP,
		transferLimiter:                   opts.TransferLimiter,
		resolveOrigin:                     opts.ResolveOrigin,
		overlayAddresses:                  opts.OverlayAddresses,
		torManager:                        opts.TorManager,
		torConfigChanged:                  opts.TorConfigChanged,
		i2pManager:                        opts.I2PManager,
		i2pConfigChanged:                  opts.I2PConfigChanged,
		i2pRegenerate:                     opts.I2PRegenerate,
		publicURLs:                        publicURLs,
		afterRestore:                      opts.AfterRestore,
		started:                           opts.Started,
		serverStatus:                      opts.ServerStatus,
		scheduler:                         opts.Scheduler,
		audit:                             opts.Audit,
		auditContext:                      opts.AuditContext,
		logSettingsChanged:                opts.LogSettingsChanged,
		fqdn:                              opts.FQDN,
		updates:                           opts.Updates,
		startedElevated:                   opts.StartedElevated,
		requestRestart:                    opts.RequestRestart,
		binaryPath:                        opts.BinaryPath,
		serviceName:                       opts.ServiceName,
		dataDir:                           opts.DataDir,
		cacheDir:                          opts.CacheDir,
		securityDB:                        opts.SecurityDB,
		allowlistLookup:                   opts.Allowlist,
		ipBlockLookup:                     opts.IPBlocks,
		decryptSecurityValue:              opts.DecryptSecurityValue,
		decryptSecurityReport:             opts.DecryptSecurityReport,
		securityNotify:                    opts.SecurityNotify,
		notificationWS:                    notificationws.NewManager(),
		securityEvent:                     opts.SecurityEvent,
		securityPGPMetadata:               opts.SecurityPGPMetadata,
		recoveryViews:                     make(map[int64]adminRecoveryView),
		profileTokenViews:                 make(map[int64]adminProfileTokenView),
		securityPGPPublic:                 opts.SecurityPGPPublic,
		generateSecurityPGP:               opts.GenerateSecurityPGP,
		rotateSecurityPGP:                 opts.RotateSecurityPGP,
		rotateInstallationSecret:          opts.RotateInstallationSecret,
		rotateEncryptionKey:               opts.RotateEncryptionKey,
		rotateAgentSigningKey:             opts.RotateAgentSigningKey,
		revokeAgentSigningKey:             opts.RevokeAgentSigningKey,
		republishSecurityPGP:              opts.RepublishSecurityPGP,
		exportSecurityPGP:                 opts.ExportSecurityPGP,
		importSecurityPGP:                 opts.ImportSecurityPGP,
		deleteSecurityPGP:                 opts.DeleteSecurityPGP,
		buildClusterBootstrap:             opts.BuildClusterBootstrap,
		validateClusterPublicURL:          opts.ValidateClusterPublicURL,
		clusterInstanceID:                 clusterInstanceID,
	}, nil
}

// Web returns the admin panel, rebuilding its route table when the
// configured admin path changes during a graceful configuration reload.
func (h *Handler) Web() http.Handler {
	var mu sync.Mutex
	mountedBase := h.config.AdminBasePath()
	mounted := h.webForBase(mountedBase)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := h.config.AdminBasePath()
		if r.URL.Path != base && !strings.HasPrefix(r.URL.Path, base+"/") {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		if mountedBase != base {
			h.routeRegistry.RemovePrefix(mountedBase)
			mountedBase = base
			mounted = h.webForBase(base)
		}
		current := mounted
		mu.Unlock()
		if account, ok := h.currentAdmin(r); ok && account.MustChangePassword {
			if r.Method != http.MethodPost || !strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/logout") {
				http.Redirect(w, r, "/server/auth/password/change-required", http.StatusSeeOther)
				return
			}
		}
		current.ServeHTTP(w, r)
	})
}

// SetWellKnownPreview installs the public-file renderer used by the read-only
// well-known administration page and its JSON preview endpoints.
func (h *Handler) SetWellKnownPreview(fn func(*http.Request, string) (contentType, body, source, status string, err error)) {
	h.wellKnownPreview = fn
}

type adminPageRoute struct {
	method  string
	path    string
	class   string
	handler http.HandlerFunc
}

func (h *Handler) customDomainPageRoutes(base string) []adminPageRoute {
	return []adminPageRoute{
		{method: http.MethodGet, path: base + "/domains", handler: h.customDomainsPage},
		{method: http.MethodGet, path: base + "/domains/{domain}", handler: h.customDomainPage},
		{method: http.MethodPost, path: base + "/domains/{domain}/suspend", handler: h.suspendCustomDomainPage},
		{method: http.MethodPost, path: base + "/domains/{domain}/unsuspend", handler: h.unsuspendCustomDomainPage},
		{method: http.MethodPost, path: base + "/domains/{domain}/delete", handler: h.deleteCustomDomainPage},
	}
}

func (h *Handler) adminAccountOrDomainPage(w http.ResponseWriter, r *http.Request) {
	first, second := r.PathValue("segment_one"), r.PathValue("segment_two")
	if first == "domains" && strings.Contains(second, ".") {
		r.SetPathValue("domain", second)
		h.customDomainPage(w, r)
		return
	}
	r.SetPathValue("admin_username", first)
	switch second {
	case "preferences":
		h.preferencesPage(w, r)
	case "notifications":
		h.notificationsPage(w, r)
	case "profile":
		h.profilePage(w, r)
	default:
		h.route(w, r)
	}
}

func (h *Handler) webForBase(base string) http.Handler {
	mux := h.routeRegistry.Fork(http.NewServeMux(), nil, "page")

	mux.HandleFunc("GET "+base+"/setup", h.setupPage)
	mux.HandleFunc("POST "+base+"/setup", h.setup)
	mux.HandleFunc("POST "+base+"/setup/account", h.setupAccount)
	mux.HandleFunc("POST "+base+"/setup/token", h.setupToken)
	mux.HandleFunc("POST "+base+"/setup/config", h.setupConfig)
	mux.HandleFunc("POST "+base+"/setup/security", h.setupSecurity)
	mux.HandleFunc("POST "+base+"/setup/totp/setup", h.setupTOTPStart)
	mux.HandleFunc("POST "+base+"/setup/totp/verify", h.setupTOTPVerify)
	mux.HandleFunc("POST "+base+"/setup/totp/recovery-keys/ack", h.setupTOTPAcknowledge)
	mux.HandleFunc("POST "+base+"/setup/services", h.setupServices)
	mux.HandleFunc("POST "+base+"/setup/complete", h.setupComplete)
	mux.HandleFunc("POST "+base+"/logout", h.logout)
	mux.HandleFunc("POST "+base+"/appearance", h.appearance)
	mux.HandleFunc("POST "+base+"/{admin_username}/preferences", h.savePreferences)
	mux.HandleFunc("GET "+base+"/{segment_one}/{segment_two}", h.adminAccountOrDomainPage)
	mux.HandleFunc("GET "+base+"/{admin_username}/notifications/preferences", h.notificationPreferencesPage)
	mux.HandleFunc("POST "+base+"/{admin_username}/notifications/preferences", h.saveNotificationPreferences)
	mux.Handle("GET "+base+"/{admin_username}/notifications/ws", h.routeHandler("stream", http.HandlerFunc(h.webNotificationsWS)))
	mux.HandleFunc("GET "+base+"/{admin_username}/notifications/clear", h.confirmClearNotifications)
	mux.HandleFunc("POST "+base+"/{admin_username}/notifications/{notification_id}/read", h.markNotificationRead)
	mux.HandleFunc("POST "+base+"/{admin_username}/notifications/read-all", h.markAllNotificationsRead)
	mux.HandleFunc("POST "+base+"/{admin_username}/notifications/clear", h.clearNotifications)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile", h.saveProfilePage)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/token/existing", h.adoptProfileTokenPage)
	mux.HandleFunc("GET "+base+"/{admin_username}/profile/security", h.profileSecurityPage)
	mux.HandleFunc("GET "+base+"/{admin_username}/profile/security/passkey.js", h.profilePasskeyScript)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/password", h.changePasswordPage)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/totp/setup", h.profileTOTPSetup)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/passkey/setup", h.profilePasskeySetup)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/passkey/reauth/challenge", h.profilePasskeyReauthChallenge)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/passkey/register", h.profilePasskeyRegister)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/passkey/{passkey_id}/rename", h.profilePasskeyRename)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/passkey/{passkey_id}/delete", h.profilePasskeyRevoke)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/totp/verify", h.profileTOTPEnable)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/totp/disable", h.profileTOTPDisable)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/totp/recovery-keys", h.profileTOTPRecoveryKeys)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/recovery-keys/ack", h.profileMFAAcknowledge)
	mux.HandleFunc("GET "+base+"/{admin_username}/profile/security/pgp", h.securityPGPProfilePage)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/pgp", h.saveSecurityPGPProfile)
	mux.HandleFunc("GET "+base+"/settings", h.settingsPage)
	mux.HandleFunc("POST "+base+"/settings", h.saveSettings)
	mux.HandleFunc("GET "+base+"/url", h.urlSettingsPage)
	mux.HandleFunc("POST "+base+"/url", h.saveURLSettingsPage)
	mux.HandleFunc("GET "+base+"/branding", h.brandingPage)
	mux.HandleFunc("POST "+base+"/branding", h.saveBrandingPage)
	mux.HandleFunc("GET "+base+"/announcements", h.announcementsPage)
	mux.HandleFunc("POST "+base+"/announcements", h.saveAnnouncementsPage)
	mux.HandleFunc("GET "+base+"/web", h.webAdminIndexPage)
	mux.HandleFunc("POST "+base+"/web", h.saveWebAdminSettingsPage)
	mux.HandleFunc("GET "+base+"/web/robots", h.webAdminRobotsPage)
	mux.HandleFunc("POST "+base+"/web/robots", h.saveWebAdminRobotsPage)
	mux.HandleFunc("GET "+base+"/web/security", h.webAdminSecurityPage)
	mux.HandleFunc("POST "+base+"/web/security", h.saveWebAdminSecurityPage)
	mux.HandleFunc("GET "+base+"/web/well-known", h.webAdminWellKnownPage)
	if h.regularUsers != nil {
		mux.HandleFunc("GET "+base+"/users", h.regularUsersPage)
		mux.HandleFunc("POST "+base+"/users", h.createRegularUserPage)
		for _, route := range h.customDomainPageRoutes(base) {
			if route.method == http.MethodGet && route.path == base+"/domains/{domain}" {
				continue
			}
			mux.HandleFunc(route.method+" "+route.path, route.handler)
		}
	}
	mux.HandleFunc("GET "+base+"/pages/help", h.helpPagesPage)
	mux.HandleFunc("POST "+base+"/pages/help", h.saveHelpPages)
	mux.HandleFunc("GET "+base+"/pages", h.pageEditorsPage)
	mux.HandleFunc("GET "+base+"/privacy", h.privacySettingsPage)
	mux.HandleFunc("GET "+base+"/network/blocklists", h.blocklistPage)
	mux.HandleFunc("GET "+base+"/network/tor", h.torPage)
	mux.HandleFunc("GET "+base+"/network/i2p", h.i2pPage)
	mux.HandleFunc("POST "+base+"/network/i2p", h.saveI2PPage)
	mux.HandleFunc("POST "+base+"/network/i2p/validate", h.validateI2PPage)
	mux.HandleFunc("POST "+base+"/network/i2p/restart", h.restartI2PPage)
	mux.HandleFunc("POST "+base+"/network/i2p/regenerate", h.regenerateI2PPage)
	mux.HandleFunc("POST "+base+"/network/tor", h.saveTorPage)
	mux.HandleFunc("POST "+base+"/network/tor/regenerate", h.regenerateTorAddressPage)
	mux.HandleFunc("POST "+base+"/network/tor/restart", h.restartTorPage)
	mux.Handle("POST "+base+"/network/tor/import", h.routeHandler("upload", http.HandlerFunc(h.importTorKeysPage)))
	mux.HandleFunc("POST "+base+"/network/tor/vanity", h.startTorVanityPage)
	mux.HandleFunc("POST "+base+"/network/tor/vanity/cancel", h.cancelTorVanityPage)
	mux.HandleFunc("POST "+base+"/network/tor/vanity/apply", h.applyTorVanityPage)
	mux.HandleFunc("POST "+base+"/network/blocklists", h.saveBlocklistPageSettings)
	mux.HandleFunc("POST "+base+"/network/blocklists/sources", h.addBlocklistPageSource)
	mux.HandleFunc("POST "+base+"/network/blocklists/sources/{id}", h.updateBlocklistPageSourceSettings)
	mux.HandleFunc("POST "+base+"/network/blocklists/sources/{id}/remove", h.removeBlocklistPageSource)
	mux.HandleFunc("POST "+base+"/network/blocklists/update", h.updateBlocklistPageSources)
	mux.HandleFunc("POST "+base+"/network/blocklists/update/{id}", h.updateBlocklistPageSource)
	mux.HandleFunc("POST "+base+"/network/blocklists/check", h.checkBlocklistPageIP)
	for _, route := range h.bootAssetPageRoutes(base) {
		mux.Handle(route.method+" "+route.path, h.routeHandler(route.class, route.handler))
	}
	for _, route := range h.tftpAccessPageRoutes(base) {
		mux.Handle(route.method+" "+route.path, h.routeHandler(route.class, route.handler))
	}
	for _, route := range h.dnsForwardingPageRoutes(base) {
		mux.Handle(route.method+" "+route.path, h.routeHandler(route.class, route.handler))
	}
	mux.HandleFunc("GET "+base+"/security/allowlist", h.allowlistPage)
	mux.HandleFunc("GET "+base+"/security/firewall", h.firewallPage)
	mux.HandleFunc("POST "+base+"/security/allowlist/add", h.addAllowlistPageEntry)
	mux.HandleFunc("POST "+base+"/security/allowlist/check", h.checkAllowlistPageIP)
	mux.HandleFunc("POST "+base+"/security/allowlist/{id}/remove", h.removeAllowlistPageEntry)
	mux.HandleFunc("GET "+base+"/security/blocked-ips", h.blockedIPsPage)
	mux.Handle("GET "+base+"/security/blocked-ips/export", h.routeHandler("download", http.HandlerFunc(h.blockedIPsExportPage)))
	mux.HandleFunc("GET "+base+"/security/blocked-ips/{ip}", h.blockedIPDetailPage)
	mux.HandleFunc("POST "+base+"/security/blocked-ips", h.addBlockedIPPage)
	mux.HandleFunc("POST "+base+"/security/blocked-ips/bulk", h.bulkUnblockBlockedIPsPage)
	mux.HandleFunc("POST "+base+"/security/blocked-ips/expired/delete", h.deleteExpiredBlockedIPsPage)
	mux.HandleFunc("POST "+base+"/security/blocked-ips/{ip}/delete", h.deleteBlockedIPPage)
	mux.HandleFunc("POST "+base+"/security/blocked-ips/{ip}/extend", h.extendBlockedIPPage)
	mux.HandleFunc("POST "+base+"/security/blocked-ips/{ip}/permanent", h.makeBlockedIPPermanentPage)
	mux.HandleFunc("GET "+base+"/network/geoip", h.geoIPPage)
	mux.HandleFunc("POST "+base+"/network/geoip", h.saveGeoIPPage)
	mux.HandleFunc("POST "+base+"/network/geoip/update", h.updateGeoIPPage)
	mux.HandleFunc("GET "+base+"/tracking", h.trackingSettingsPage)
	mux.HandleFunc("POST "+base+"/tracking", h.saveTrackingSettings)
	mux.HandleFunc("POST "+base+"/tracking/test", h.testTrackingConnection)
	mux.HandleFunc("POST "+base+"/privacy", h.savePrivacySettings)
	mux.HandleFunc("POST "+base+"/privacy/preview", h.previewPrivacySettings)
	for _, page := range []string{"about", "privacy", "terms", "footer"} {
		mux.HandleFunc("POST "+base+"/pages/"+page, h.savePageEditor)
		mux.HandleFunc("POST "+base+"/pages/"+page+"/reset", h.resetPageEditor)
		mux.HandleFunc("POST "+base+"/pages/"+page+"/preview", h.previewPageEditor)
	}
	mux.HandleFunc("GET "+base+"/updates", h.updatesPage)
	mux.HandleFunc("POST "+base+"/updates/save", h.saveUpdateSettings)
	mux.HandleFunc("POST "+base+"/updates/check", h.checkForUpdates)
	mux.HandleFunc("POST "+base+"/updates/apply", h.installUpdate)
	mux.HandleFunc("GET "+base+"/scheduler", h.schedulerPage)
	for id := range h.config.Server.Scheduler.Tasks {
		taskID := id
		mux.HandleFunc("POST "+base+"/scheduler/"+taskID, func(w http.ResponseWriter, r *http.Request) {
			r.SetPathValue("id", taskID)
			h.updateScheduledTask(w, r)
		})
		mux.HandleFunc("POST "+base+"/scheduler/"+taskID+"/run", func(w http.ResponseWriter, r *http.Request) {
			r.SetPathValue("id", taskID)
			h.runScheduledTask(w, r)
		})
		mux.HandleFunc("POST "+base+"/scheduler/"+taskID+"/enable", func(w http.ResponseWriter, r *http.Request) {
			r.SetPathValue("id", taskID)
			h.enableScheduledTask(w, r)
		})
		mux.HandleFunc("POST "+base+"/scheduler/"+taskID+"/disable", func(w http.ResponseWriter, r *http.Request) {
			r.SetPathValue("id", taskID)
			h.disableScheduledTask(w, r)
		})
	}
	mux.HandleFunc("GET "+base+"/logs", h.logsPage)
	mux.HandleFunc("GET "+base+"/logs/audit", h.logsPage)
	mux.HandleFunc("GET "+base+"/logs/settings", h.logSettingsPage)
	mux.HandleFunc("POST "+base+"/logs/settings", h.saveLogSettingsPage)
	mux.HandleFunc("POST "+base+"/logs/test-format", h.testLogFormatPage)
	mux.HandleFunc("GET "+base+"/logs/security/fail2ban", h.fail2banPage)
	mux.Handle("GET "+base+"/logs/security/fail2ban/download", h.routeHandler("download", http.HandlerFunc(h.fail2banDownload)))
	mux.Handle("GET "+base+"/logs/{type}/download", h.routeHandler("download", http.HandlerFunc(h.downloadLog)))
	mux.Handle("GET "+base+"/logs/{type}/export", h.routeHandler("download", http.HandlerFunc(h.webLogExport)))
	mux.HandleFunc("GET "+base+"/logs/{type}", h.logsPage)
	for kind := range h.logTypes() {
		logType := kind
		mux.HandleFunc("POST "+base+"/logs/"+logType+"/clear", func(w http.ResponseWriter, r *http.Request) {
			r.SetPathValue("type", logType)
			h.clearLog(w, r)
		})
	}
	mux.HandleFunc("GET "+base+"/email", h.emailPage)
	mux.HandleFunc("POST "+base+"/email", h.saveEmailSettings)
	mux.HandleFunc("POST "+base+"/email/test", h.sendTestEmail)
	mux.HandleFunc("GET "+base+"/email/templates", h.emailTemplatesPage)
	mux.HandleFunc("GET "+base+"/email/templates/{name}", h.editEmailTemplatePage)
	mux.HandleFunc("POST "+base+"/email/templates/{name}", h.saveEmailTemplate)
	mux.HandleFunc("POST "+base+"/email/templates/{name}/preview", h.previewEmailTemplate)
	mux.HandleFunc("POST "+base+"/email/templates/{name}/reset", h.resetEmailTemplate)
	mux.HandleFunc("POST "+base+"/email/templates/{name}/test", h.sendTemplateTest)
	mux.HandleFunc("GET "+base+"/security/tokens", h.adminTokensPage)
	mux.HandleFunc("POST "+base+"/security/tokens/{token_id}/revoke", h.revokeAdminToken)
	mux.HandleFunc("POST "+base+"/security/tokens/{token_id}/rotate", h.rotateAdminTokenPage)
	mux.HandleFunc("GET "+base+"/security/reports", h.securityReportsPage)
	mux.HandleFunc("GET "+base+"/security/reports/{tracking_id}", h.securityReportDetailPage)
	mux.HandleFunc("POST "+base+"/security/reports/{tracking_id}", h.updateSecurityReport)
	mux.HandleFunc("GET "+base+"/security/policy", h.securityPolicyPage)
	mux.HandleFunc("POST "+base+"/security/policy", h.saveSecurityPolicy)
	mux.HandleFunc("POST "+base+"/security/policy/reset", h.resetSecurityPolicy)
	mux.HandleFunc("GET "+base+"/security/thanks", h.securityThanksPage)
	mux.HandleFunc("POST "+base+"/security/thanks/{tracking_id}", h.updateSecurityThanks)
	mux.HandleFunc("GET "+base+"/security/keypair", h.securityKeypairPage)
	mux.HandleFunc("GET "+base+"/security/encryption", h.securityEncryptionPage)
	mux.HandleFunc("GET "+base+"/security/locked-accounts", h.lockedAccountsPage)
	mux.HandleFunc("POST "+base+"/security/locked-accounts/{kind}/{id}/unlock", h.unlockAccountPage)
	mux.HandleFunc("GET "+base+"/security/auth", h.securityAuthPage)
	mux.HandleFunc("POST "+base+"/security/auth", h.saveSecurityAuthPage)
	mux.HandleFunc("GET "+base+"/security/auth/{kind}", h.externalAuthProviderListPage)
	mux.HandleFunc("GET "+base+"/security/auth/{kind}/new", h.externalAuthProviderNewPage)
	mux.HandleFunc("POST "+base+"/security/auth/{kind}/new", h.saveExternalAuthProviderPage)
	mux.HandleFunc("POST "+base+"/security/auth/{kind}/enabled", h.saveExternalAuthFamilyEnabledPage)
	mux.HandleFunc("GET "+base+"/security/auth/{kind}/{provider}", h.externalAuthProviderDetailPage)
	mux.HandleFunc("POST "+base+"/security/auth/{kind}/{provider}", h.saveExternalAuthProviderPage)
	mux.HandleFunc("POST "+base+"/security/auth/{kind}/{provider}/remove", h.removeExternalAuthProviderPage)
	mux.HandleFunc("POST "+base+"/security/auth/ldap/{provider}/test", h.testLDAPProviderPage)
	mux.Handle("POST "+base+"/security/auth/saml/{provider}/certificate", h.routeHandler("upload", http.HandlerFunc(h.samlProviderCertificatePage)))
	mux.HandleFunc("GET "+base+"/security/settings", h.securitySettingsPage)
	mux.HandleFunc("POST "+base+"/security/settings", h.saveSecuritySettingsPage)
	mux.HandleFunc("GET "+base+"/security/report-settings", h.browserReportSettingsPage)
	mux.HandleFunc("POST "+base+"/security/report-settings", h.saveBrowserReportSettingsPage)
	mux.Handle("GET "+base+"/security/keypair/public", h.routeHandler("download", http.HandlerFunc(h.downloadSecurityPublicKey)))
	mux.HandleFunc("POST "+base+"/security/keypair/generate", h.generateSecurityKeypair)
	mux.HandleFunc("POST "+base+"/security/keypair/rotate", h.rotateSecurityKeypair)
	mux.HandleFunc("POST "+base+"/security/keypair/publish", h.republishSecurityKeypair)
	mux.Handle("POST "+base+"/security/keypair/export", h.routeHandler("download", http.HandlerFunc(h.exportSecurityPrivateKey)))
	mux.Handle("POST "+base+"/security/keypair/import", h.routeHandler("upload", http.HandlerFunc(h.importSecurityPrivateKey)))
	mux.HandleFunc("POST "+base+"/security/keypair/delete", h.deleteSecurityKeypair)
	mux.HandleFunc("POST "+base+"/security/keypair/installation-secret/rotate", h.rotateInstallationSecretPage)
	mux.HandleFunc("POST "+base+"/security/encryption/rotate", h.rotateEncryptionKeyPage)
	mux.HandleFunc("GET "+base+"/agents", h.agentsPage)
	mux.HandleFunc("POST "+base+"/agents/signing-key/rotate", h.rotateAgentSigningKeyPage)
	mux.HandleFunc("POST "+base+"/agents/signing-key/revoke", h.revokeAgentSigningKeyPage)
	mux.HandleFunc("GET "+base+"/nodes", h.clusterNodesPage)
	mux.HandleFunc("GET "+base+"/nodes/{node}", h.clusterNodeDetailPage)
	mux.HandleFunc("GET "+base+"/nodes/settings", h.clusterNodeSettingsPage)
	mux.HandleFunc("POST "+base+"/nodes/settings", h.saveClusterNodeSettingsPage)
	mux.HandleFunc("GET "+base+"/agents/add", h.addAgentPage)
	mux.HandleFunc("POST "+base+"/agents/add", h.createAgentPage)
	mux.HandleFunc("POST "+base+"/agents/{agent_name}/edit", h.updateAgentPage)
	mux.HandleFunc("POST "+base+"/agents/{agent_name}/token", h.regenerateAgentPage)
	mux.HandleFunc("POST "+base+"/agents/{agent_name}/delete", h.removeAgentPage)
	mux.HandleFunc("GET "+base+"/ssl", h.sslPage)
	mux.HandleFunc("POST "+base+"/ssl", h.saveSSLSettings)
	mux.HandleFunc("POST "+base+"/ssl/dns-credentials", h.saveDNSCredentials)
	mux.HandleFunc("GET "+base+"/backup", h.backupPage)
	mux.HandleFunc("POST "+base+"/backup/settings", h.saveBackupSettings)
	mux.HandleFunc("POST "+base+"/backup/password", h.setBackupPassword)
	mux.HandleFunc("POST "+base+"/backup/password/remove", h.removeBackupPassword)
	mux.Handle("GET "+base+"/backup/download", h.routeHandler("download", http.HandlerFunc(h.downloadBackup)))
	mux.HandleFunc("POST "+base+"/backup", h.createBackup)
	mux.HandleFunc("POST "+base+"/backup/test", h.testBackup)
	mux.HandleFunc("POST "+base+"/backup/{id}/delete", h.deleteBackup)
	mux.HandleFunc("POST "+base+"/backup/restore", h.restoreBackup)
	mux.HandleFunc("GET "+base+"/info", h.infoPage)
	mux.Handle(base, http.HandlerFunc(h.fallback))
	mux.Handle(base+"/", http.HandlerFunc(h.fallback))
	mux.HandleFunc("GET "+base, h.dashboard)
	mux.HandleFunc("GET "+base+"/", h.route)

	return h.withPrivacySignal(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, base+"/") {
			parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, base+"/"), "/"), "/")
			if len(parts) == 3 && parts[1] == "profile" && parts[2] == "token" && parts[0] != "" {
				r.SetPathValue("admin_username", parts[0])
				h.issueProfileTokenPage(w, r)
				return
			}
		}
		mux.ServeHTTP(w, r)
	}))
}

// WebPrefixes returns the pattern the main router mounts this surface
// on.
func (h *Handler) WebPrefixes() []string {
	return []string{h.config.AdminBasePath() + "/"}
}

// csrfToken returns the request's double-submit token, minting and
// setting one when the request carried none. It reuses the same cookie
// the rest of the site's forms use: the token defends against a
// cross-site POST regardless of which account space it targets.
func (h *Handler) csrfToken(w http.ResponseWriter, r *http.Request) string {
	secrets := middleware.CSRFSecrets(h.securityDB, time.Now())
	if cookie, err := r.Cookie(middleware.DefaultCSRFCookie); err == nil && security.VerifyCSRFToken(secrets, cookie.Value, time.Now()) {
		if r.Method == http.MethodGet {
			h.setCSRFCookie(w, r, cookie.Value)
		}
		return cookie.Value
	}
	if r.Method != http.MethodGet && !h.isInitialSetupRequest(r) {
		return ""
	}
	return h.issueCSRFCookie(w, r, secrets)
}

func (h *Handler) rotateCSRFCookie(w http.ResponseWriter, r *http.Request) string {
	if !strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/logout") && !h.isInitialSetupRequest(r) {
		return h.csrfToken(w, r)
	}
	return h.issueCSRFCookie(w, r, middleware.CSRFSecrets(h.securityDB, time.Now()))
}

func (h *Handler) isInitialSetupRequest(r *http.Request) bool {
	return r != nil && r.Method == http.MethodPost && r.URL.Path == h.config.AdminBasePath()+"/setup"
}

func (h *Handler) issueCSRFCookie(w http.ResponseWriter, r *http.Request, secrets []security.Secret) string {
	if len(secrets) == 0 {
		return ""
	}
	token, err := security.NewCSRFToken(secrets[0])
	if err != nil {
		return ""
	}
	h.setCSRFCookie(w, r, token)
	return token
}

func (h *Handler) setCSRFCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     middleware.DefaultCSRFCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   30 * 24 * 60 * 60,
		HttpOnly: false,
		Secure:   h.isHTTPS != nil && h.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
}

// requestLanguage resolves the active language for r per PART 31's
// fallback chain (query param -> cookie -> Accept-Language -> default),
// or always the configured default when i18n is disabled. A `?lang=`
// query parameter persists the choice via cookie so it survives past
// the current request, per PART 31's "Language Selection via Query
// Parameter".
func requestLanguage(cfg *config.Config, w http.ResponseWriter, r *http.Request) string {
	if !cfg.Server.I18n.Enabled {
		return cfg.Server.I18n.DefaultLanguage
	}
	lang := i18n.LangFromRequestCookie(r, cfg.Server.I18n.CookieName)
	if q := r.URL.Query().Get("lang"); q != "" && i18n.IsSupported(strings.ToLower(strings.TrimSpace(q))) {
		i18n.SetLanguageCookieNamed(w, cfg.Server.I18n.CookieName, lang, cfg.Server.I18n.CookieMaxAge.Duration())
	}
	return lang
}

func (h *Handler) translate(w http.ResponseWriter, r *http.Request, key string) string {
	return i18n.Translate(requestLanguage(h.config, w, r), key)
}

// page builds the data every admin template receives.
func (h *Handler) page(w http.ResponseWriter, r *http.Request, title string, data any) template.Page {
	theme := "dark"
	if cookie, err := r.Cookie("admin_theme"); err == nil {
		switch cookie.Value {
		case "dark", "light", "auto":
			theme = cookie.Value
		}
	}
	adminName := ""
	prefs := Preferences{Theme: theme, FontSize: "medium", DateFormat: "auto", TimeFormat: "auto"}
	if current, ok := h.currentAdmin(r); ok {
		adminName = current.Username
		if stored, err := h.svc.Preferences(r.Context(), current.ID); err == nil {
			prefs = stored
		}
	}
	section := ""
	serverStatus := template.AdminServerStatus{StatusText: "Issues"}
	if h.serverStatus != nil {
		serverStatus = h.serverStatus(r.Context())
	}
	switch r.URL.Path {
	case h.config.AdminBasePath() + "/", h.config.AdminBasePath():
		section = "dashboard"
	case h.config.AdminBasePath() + "/settings":
		section = "settings"
	case h.config.AdminBasePath() + "/url":
		section = "settings"
	case h.config.AdminBasePath() + "/branding":
		section = "settings"
	case h.config.AdminBasePath() + "/logs", h.config.AdminBasePath() + "/logs/audit", h.config.AdminBasePath() + "/logs/settings", h.config.AdminBasePath() + "/logs/security/fail2ban":
		section = "logs"
	case h.config.AdminBasePath() + "/announcements":
		section = "announcements"
	case h.config.AdminBasePath() + "/users":
		section = "users"
	case h.config.AdminBasePath() + "/privacy":
		section = "privacy"
	case h.config.AdminBasePath() + "/boot-assets", h.config.AdminBasePath() + "/boot-assets/add":
		section = "boot_assets"
	case h.config.AdminBasePath() + "/network/blocklists":
		section = "blocklists"
	case h.config.AdminBasePath() + "/network/tor":
		section = "tor"
	case h.config.AdminBasePath() + "/network/i2p":
		section = "i2p"
	case h.config.AdminBasePath() + "/network/geoip":
		section = "geoip"
	case h.config.AdminBasePath() + "/tftp/access":
		section = "tftp"
	case h.config.AdminBasePath() + "/dns/forwarding":
		section = "dns_forwarding"
	case h.config.AdminBasePath() + "/dns/client-credentials":
		section = "dns_client_credentials"
	case h.config.AdminBasePath() + "/tracking":
		section = "tracking"
	case h.config.AdminBasePath() + "/pages/help":
		section = "pages"
	case h.config.AdminBasePath() + "/pages":
		section = "pages"
	case h.config.AdminBasePath() + "/updates":
		section = "updates"
	case h.config.AdminBasePath() + "/scheduler":
		section = "scheduler"
	case h.config.AdminBasePath() + "/logs":
		section = "logs"
	case h.config.AdminBasePath() + "/logs/audit":
		section = "logs"
	case h.config.AdminBasePath() + "/email":
		section = "email"
	case h.config.AdminBasePath() + "/security/tokens":
		section = "tokens"
	case h.config.AdminBasePath() + "/security/allowlist":
		section = "allowlist"
	case h.config.AdminBasePath() + "/security/blocked-ips":
		section = "blocked_ips"
	case h.config.AdminBasePath() + "/security/reports":
		section = "security"
	case h.config.AdminBasePath() + "/security/locked-accounts":
		section = "locked_accounts"
	case h.config.AdminBasePath() + "/ssl":
		section = "ssl"
	case h.config.AdminBasePath() + "/info":
		section = "info"
	case h.config.AdminBasePath() + "/backup":
		section = "backup"
	case h.config.AdminBasePath() + "/agents":
		section = "agents"
	}
	if strings.HasPrefix(r.URL.Path, h.config.AdminBasePath()+"/agents/") {
		section = "agents"
	}
	if strings.HasPrefix(r.URL.Path, h.config.AdminBasePath()+"/security/reports") {
		section = "security"
	}
	if strings.HasPrefix(r.URL.Path, h.config.AdminBasePath()+"/security/blocked-ips") {
		section = "blocked_ips"
	}
	if strings.HasPrefix(r.URL.Path, h.config.AdminBasePath()+"/security/") {
		if section != "locked_accounts" && section != "allowlist" {
			section = "security"
		}
	}
	if strings.HasPrefix(r.URL.Path, h.config.AdminBasePath()+"/email/templates") {
		section = "email"
	}
	if adminName != "" && r.URL.Path == h.config.AdminBasePath()+"/"+adminName+"/preferences" {
		section = "preferences"
	}
	if adminName != "" && strings.HasPrefix(r.URL.Path, h.config.AdminBasePath()+"/"+adminName+"/profile") {
		section = "profile"
	}
	p := template.Page{
		Title:                title,
		ServerStatus:         serverStatus,
		AppName:              h.config.Server.ApplicationName,
		Language:             requestLanguage(h.config, w, r),
		Base:                 h.config.AdminBasePath(),
		CSRF:                 h.csrfToken(w, r),
		Data:                 data,
		Admin:                true,
		Theme:                prefs.Theme,
		AdminFontSize:        prefs.FontSize,
		AdminReduceMotion:    prefs.ReduceMotion,
		AdminDateFormat:      prefs.DateFormat,
		AdminTimeFormat:      prefs.TimeFormat,
		AdminName:            adminName,
		AdminSection:         section,
		AdminBreadcrumb:      h.adminBreadcrumb(w, r, adminName, title),
		MultiUserEnabled:     h.regularUsers != nil,
		ToastDuration:        strconv.FormatFloat(h.config.Server.Notifications.WebUI.Duration.Duration().Seconds(), 'f', -1, 64),
		ToastWarningDuration: strconv.FormatFloat(h.config.Server.Notifications.WebUI.WarningDuration.Duration().Seconds(), 'f', -1, 64),
		ToastPosition:        h.config.Server.Notifications.WebUI.Position,
		ToastRuntimeURL:      "/static/css/runtime.css?v=" + version.AssetStamp() + "-" + h.config.ToastRuntimeStamp(),
		Announcements:        h.activeAnnouncementViews(r, time.Now().UTC()),
		RequestPath:          r.URL.Path,
	}
	if current, ok := h.currentAdmin(r); ok {
		store := serverstore.New(h.svc.store.db)
		items, itemsErr := store.ListNotifications(r.Context(), serverstore.AccountAdmin, current.ID, false)
		count, countErr := store.UnreadNotificationCount(r.Context(), serverstore.AccountAdmin, current.ID)
		if itemsErr == nil && countErr == nil {
			if len(items) > 5 {
				items = items[:5]
			}
			p.NotificationCenter = adminNotificationCenter(p.Language, h.config.AdminBasePath(), current.Username, p.CSRF, items, count)
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		if section == "preferences" {
			p.Notice = i18n.Translate(p.Language, "admin_preferences.saved")
		} else {
			p.Notice = i18n.Translate(p.Language, "admin_panel.settings_saved")
		}
	}
	if section == "tokens" && r.URL.Query().Get("revoked") == "1" {
		p.Notice = i18n.Translate(p.Language, "tokens.revoked_notice")
	}
	return p
}

func (h *Handler) adminBreadcrumb(w http.ResponseWriter, r *http.Request, adminName, title string) []template.AdminBreadcrumbItem {
	base := strings.TrimRight(h.config.AdminBasePath(), "/")
	if r.URL.Path == base || r.URL.Path == base+"/" || !strings.HasPrefix(r.URL.Path, base+"/") {
		return nil
	}
	relative := strings.TrimPrefix(r.URL.Path, base+"/")
	parts := strings.Split(relative, "/")
	if len(parts) == 0 || parts[0] == "" {
		return nil
	}
	items := []template.AdminBreadcrumbItem{{Label: h.translate(w, r, "nav.dashboard"), URL: base}}
	if adminName != "" && parts[0] == adminName {
		return append(items,
			template.AdminBreadcrumbItem{Label: adminName},
			template.AdminBreadcrumbItem{Label: title, Current: true},
		)
	}
	section := parts[0]
	if !user.IsAdminSectionName(section) {
		return nil
	}
	sectionPath := adminSectionRootPath(section, h.regularUsers != nil)
	if sectionPath != "" {
		sectionPath = base + sectionPath
	}
	items = append(items, template.AdminBreadcrumbItem{Label: h.adminSectionLabel(w, r, section), URL: sectionPath})
	return append(items, template.AdminBreadcrumbItem{Label: title, Current: true})
}

func adminSectionRootPath(section string, multiUser bool) string {
	switch section {
	case "agents", "announcements", "backup", "boot-assets", "branding", "email", "info", "logs", "nodes", "pages", "privacy", "scheduler", "settings", "ssl", "tracking", "updates", "url":
		return "/" + section
	case "domains", "users":
		if multiUser {
			return "/" + section
		}
		return ""
	default:
		return ""
	}
}

func (h *Handler) adminSectionLabel(w http.ResponseWriter, r *http.Request, section string) string {
	keys := map[string]string{
		"agents": "admin_agents.nav", "announcements": "admin_announcements.title", "backup": "admin_backup.nav",
		"boot-assets": "admin_boot_assets.title",
		"dns":         "admin_dns_forwarding.nav", "email": "admin_email.nav",
		"info": "admin_panel.server_information", "logs": "admin_logs.nav", "network": "admin_agents.network",
		"nodes": "admin_cluster_nodes.title", "pages": "admin_pages.nav", "privacy": "admin_privacy.title",
		"scheduler": "admin_scheduler.nav", "security": "admin_security.navigation", "settings": "nav.settings",
		"ssl": "admin_ssl.nav", "tftp": "admin_tftp.nav", "tracking": "admin_tracking.nav",
		"update": "admin_updates.nav", "updates": "admin_updates.nav", "url": "admin_url.title",
		"users": "admin_users.title",
	}
	if key := keys[section]; key != "" {
		return h.translate(w, r, key)
	}
	return strings.ToUpper(section[:1]) + section[1:]
}

// preferencesPage renders the authenticated administrator's own appearance
// preferences and refuses paths naming another administrator.
func (h *Handler) preferencesPage(w http.ResponseWriter, r *http.Request) {
	current, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	lang := requestLanguage(h.config, w, r)
	title := i18n.Translate(lang, "admin_preferences.title")
	prefs, err := h.svc.Preferences(r.Context(), current.ID)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminpreferences", title, Preferences{}, i18n.Translate(lang, "admin_preferences.load_error"))
		return
	}
	h.render(w, r, http.StatusOK, "adminpreferences", title, prefs)
}

// savePreferences persists the authenticated administrator's settings.
func (h *Handler) savePreferences(w http.ResponseWriter, r *http.Request) {
	current, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	lang := requestLanguage(h.config, w, r)
	title := i18n.Translate(lang, "admin_preferences.title")
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "adminpreferences", title, Preferences{}, i18n.Translate(lang, "admin_preferences.form_error"))
		return
	}
	prefs := Preferences{
		Theme: formValue(r, "theme"), FontSize: formValue(r, "font_size"),
		ReduceMotion: formValue(r, "reduce_motion") == "1",
		DateFormat:   formValue(r, "date_format"), TimeFormat: formValue(r, "time_format"),
	}
	if err := h.svc.SavePreferences(r.Context(), current.ID, prefs); err != nil {
		status, message := http.StatusInternalServerError, i18n.Translate(lang, "admin_preferences.save_error")
		if errors.Is(err, ErrInvalidPreferences) {
			status, message = http.StatusBadRequest, i18n.Translate(lang, "admin_preferences.validation_error")
		}
		h.renderErr(w, r, status, "adminpreferences", title, prefs, message)
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/"+current.Username+"/preferences?saved=1")
}

func (h *Handler) requireAdminSelf(w http.ResponseWriter, r *http.Request) (Admin, bool) {
	current, ok := h.requireAdmin(w, r)
	if !ok {
		return Admin{}, false
	}
	if r.PathValue("admin_username") != current.Username {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return Admin{}, false
	}
	return current, true
}

// render writes a page, or a plain error when the template surface is
// switched off.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, status int, name, title string, data any) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	if err := h.templates.Render(w, status, name, h.page(w, r, title, data)); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

// renderErr writes a page with a failure message attached.
func (h *Handler) renderErr(w http.ResponseWriter, r *http.Request, status int, name, title string, data any, message string) {
	if h.templates == nil {
		http.Error(w, message, status)
		return
	}
	p := h.page(w, r, title, data)
	p.Error = message
	if err := h.templates.Render(w, status, name, p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

// redirect answers a successful form submission with a 303, so reloading
// the resulting page does not resubmit the form.
func redirect(w http.ResponseWriter, r *http.Request, target string) {
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// SessionCookieName is the cookie an admin session is carried in. It is
// exported so the shared /server/auth/login handler in server/handler
// can set the same cookie on a successful admin sign-in.
func SessionCookieName(cfg *config.Config) string {
	name := cfg.Server.Session.Admin.CookieName
	if name == "" {
		name = "admin_session"
	}
	return name
}

// SetSessionCookie writes the admin session cookie.
func SetSessionCookie(w http.ResponseWriter, r *http.Request, cfg *config.Config, token string, resolveHTTPS ...func(*http.Request) bool) {
	sess := cfg.Server.Session
	maxAge := int(sess.Admin.MaxAge.Duration().Seconds())
	if maxAge <= 0 {
		maxAge = int(SessionLifetime.Seconds())
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName(cfg),
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: sess.HTTPOnly,
		Secure:   cookieSecureWithResolver(sess.Secure, r, firstHTTPSResolver(resolveHTTPS)),
		SameSite: sameSite(sess.SameSite),
	})
}

// ClearSessionCookie removes the admin session cookie.
func ClearSessionCookie(w http.ResponseWriter, r *http.Request, cfg *config.Config, resolveHTTPS ...func(*http.Request) bool) {
	sess := cfg.Server.Session
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName(cfg),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: sess.HTTPOnly,
		Secure:   cookieSecureWithResolver(sess.Secure, r, firstHTTPSResolver(resolveHTTPS)),
		SameSite: sameSite(sess.SameSite),
	})
}

// cookieSecure resolves the configured setting with the trusted request
// scheme, falling back to transport TLS when no resolver was injected.
func (h *Handler) cookieSecure(setting string, r *http.Request) bool {
	return cookieSecureWithResolver(setting, r, h.isHTTPS)
}

func cookieSecureWithResolver(setting string, r *http.Request, resolveHTTPS func(*http.Request) bool) bool {
	switch strings.ToLower(strings.TrimSpace(setting)) {
	case "true":
		return true
	case "false":
		return false
	default:
		if resolveHTTPS != nil {
			return resolveHTTPS(r)
		}
		return r != nil && r.TLS != nil
	}
}

func firstHTTPSResolver(resolvers []func(*http.Request) bool) func(*http.Request) bool {
	if len(resolvers) == 0 {
		return nil
	}
	return resolvers[0]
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
	cookie, err := r.Cookie(SessionCookieName(h.config))
	if err != nil {
		return ""
	}
	return cookie.Value
}

// currentAdmin resolves the signed-in Server Admin behind a request.
func (h *Handler) currentAdmin(r *http.Request) (Admin, bool) {
	token := h.sessionToken(r)
	if token == "" {
		return Admin{}, false
	}
	var found Admin
	var err error
	if h.svc.ExtendSessionOnActivity() && r.Method != http.MethodHead {
		found, err = h.svc.CurrentAdmin(r.Context(), token)
	} else {
		found, err = h.svc.CurrentAdminReadOnly(r.Context(), token)
	}
	if err != nil {
		return Admin{}, false
	}
	return found, true
}

// setupData is the first-run setup page payload.
type setupData struct {
	Token              string
	SetupToken         string
	Username           string
	Email              string
	AppName            string
	GeneratedPassword  string
	PublicOrigin       string
	Mode               string
	PrimaryForwarder   string
	SecondaryForwarder string
	PrimaryEndpoint    string
	SecondaryEndpoint  string
	ForwarderChoices   []config.DNSForwarderChoice
	Timezone           string
	Step               string
	StepNumber         int
	APISecret          string
	TOTPSecret         string
	TOTPURI            string
	TOTPQRCode         string
	RecoveryKeys       []string
	AcknowledgementID  string
	TwoFactor          bool
	HTTPSEnabled       bool
	MultiUserEnabled   bool
	Reauth             bool
}

// dashboardData is the landing page payload.
type dashboardData struct {
	ApplicationName string
	Tagline         string
	Mode            string
	Listen          string
	Port            int
	Uptime          string
}

// setupPage renders the first-run wizard, or sends the visitor to the
// shared sign-in page once an admin already exists.
func (h *Handler) setupPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	reauth := r.URL.Query().Get("reauth") == "1"
	needsSetup, err := h.svc.NeedsSetup(r.Context())
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), setupData{}, h.translate(w, r, "admin_panel.setup_status_error"))
		return
	}
	if !needsSetup && !reauth {
		if _, ok := h.currentAdmin(r); ok {
			redirect(w, r, h.config.AdminBasePath()+"/")
			return
		}
		if h.isRegularUser != nil && h.isRegularUser(r) {
			redirect(w, r, "/users")
			return
		}
		redirect(w, r, "/server/auth/login")
		return
	}
	if reauth && needsSetup {
		redirect(w, r, h.config.AdminBasePath()+"/setup")
		return
	}
	data := h.setupPageData("token", "")
	data.Reauth = reauth
	title := h.translate(w, r, "admin_panel.setup_title")
	if reauth {
		title = h.translate(w, r, "admin_panel.restore_reauth_title")
	}
	h.render(w, r, http.StatusOK, "adminsetup", title, data)
}

// setup verifies the initial setup token and renders the first unfinished step.
func (h *Handler) setup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("token", ""), h.translate(w, r, "admin_panel.setup_form_error"))
		return
	}

	token := formValue(r, "setup_token")
	if formValue(r, "restore_reauth") == "1" {
		token = formValue(r, "token")
		ip := r.RemoteAddr
		if h.clientIP != nil {
			ip = h.clientIP(r)
		}
		sessionToken, _, err := h.svc.ReauthenticatePrimary(r.Context(), token, ip, r.UserAgent())
		if err != nil {
			h.renderErr(w, r, http.StatusUnauthorized, "adminsetup", h.translate(w, r, "admin_panel.restore_reauth_title"), setupData{Token: token, Reauth: true}, h.translate(w, r, "admin_panel.setup_token_error"))
			return
		}
		SetSessionCookie(w, r, h.config, sessionToken, h.isHTTPS)
		h.rotateCSRFCookie(w, r)
		redirect(w, r, h.config.AdminBasePath()+"/")
		return
	}
	progress, err := h.svc.VerifySetupToken(r.Context(), token)
	if err != nil {
		h.renderErr(w, r, http.StatusUnauthorized, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("token", ""), h.translate(w, r, "admin_panel.setup_token_error"))
		return
	}
	h.render(w, r, http.StatusOK, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupProgressPageData(progress, token))
}

func (h *Handler) setupPageData(step, token string) setupData {
	timezone := strings.TrimSpace(os.Getenv("TZ"))
	if timezone == "" {
		timezone = "America/New_York"
	}
	data := setupData{SetupToken: token, Username: "steward", AppName: h.config.Server.ApplicationName, Step: step, StepNumber: setupStepNumber(step),
		PublicOrigin: h.config.Server.PublicOrigin, Mode: h.config.Server.Mode, Timezone: timezone,
		HTTPSEnabled: h.config.Server.SSL.Enabled, MultiUserEnabled: h.config.Server.Users.Enabled,
		PrimaryForwarder:   h.config.DNS.Forwarders.Primary.Profile + "|" + h.config.DNS.Forwarders.Primary.Transport,
		SecondaryForwarder: h.config.DNS.Forwarders.Secondary.Profile + "|" + h.config.DNS.Forwarders.Secondary.Transport,
		PrimaryEndpoint:    h.config.DNS.Forwarders.Primary.Endpoint, SecondaryEndpoint: h.config.DNS.Forwarders.Secondary.Endpoint,
		ForwarderChoices: config.DNSForwarderChoices()}
	if step == "account" {
		policy := user.PasswordPolicy{MinLength: h.svc.password.MinLength, RequireUppercase: h.svc.password.RequireUppercase,
			RequireLowercase: h.svc.password.RequireLowercase, RequireNumber: h.svc.password.RequireNumber,
			RequireSpecial: h.svc.password.RequireSpecial}
		for range 8 {
			password, err := security.GenerateToken(security.PrefixAdmin)
			if err != nil {
				break
			}
			if policy.ValidatePassword(password) == nil {
				data.GeneratedPassword = password
				break
			}
		}
	}
	return data
}

func setupStepNumber(step string) int {
	steps := map[string]int{"account": 1, "token": 2, "config": 3, "security": 4, "totp_setup": 4,
		"totp_verify": 4, "totp_ack": 4, "services": 5, "complete": 6}
	return steps[step]
}

func (h *Handler) setupProgressPageData(progress SetupProgress, token string) setupData {
	step := "complete"
	if len(progress.Pending) > 0 {
		step = progress.Pending[0]
		if step == "security" && progress.TwoFactorRequired {
			step = "totp_setup"
		}
	}
	return h.setupPageData(step, token)
}

func (h *Handler) setupPostToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("account", ""), h.translate(w, r, "admin_panel.setup_form_error"))
		return "", false
	}
	token := formValue(r, "setup_token")
	if _, err := h.svc.VerifySetupToken(r.Context(), token); err != nil {
		h.renderErr(w, r, http.StatusUnauthorized, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("token", ""), h.translate(w, r, "admin_panel.setup_token_error"))
		return "", false
	}
	return token, true
}

func (h *Handler) setupAccount(w http.ResponseWriter, r *http.Request) {
	token, ok := h.setupPostToken(w, r)
	if !ok {
		return
	}
	password := r.PostFormValue("password")
	if password != r.PostFormValue("confirm_password") {
		h.renderErr(w, r, http.StatusBadRequest, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), setupData{Step: "account", StepNumber: 1, SetupToken: token, Username: formValue(r, "username"), Email: formValue(r, "email")}, h.translate(w, r, "admin_panel.setup_password_mismatch"))
		return
	}
	if _, err := h.svc.CreateSetupAdmin(r.Context(), token, formValue(r, "username"), formValue(r, "email"), password); err != nil {
		status, key := setupWebError(err)
		data := h.setupPageData("account", token)
		data.Username, data.Email = formValue(r, "username"), formValue(r, "email")
		h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), data, h.translate(w, r, key))
		return
	}
	h.render(w, r, http.StatusOK, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("token", token))
}

func (h *Handler) setupToken(w http.ResponseWriter, r *http.Request) {
	token, ok := h.setupPostToken(w, r)
	if !ok {
		return
	}
	secret, err := h.svc.IssueSetupAPITokenForWeb(r.Context(), token)
	if err != nil {
		status, key := setupWebError(err)
		h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("token", token), h.translate(w, r, key))
		return
	}
	data := h.setupPageData("token", token)
	data.APISecret = secret
	h.render(w, r, http.StatusOK, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), data)
}

func (h *Handler) setupConfig(w http.ResponseWriter, r *http.Request) {
	token, ok := h.setupPostToken(w, r)
	if !ok {
		return
	}
	if formValue(r, "token_ack") != "1" {
		secret, err := h.svc.IssueSetupAPITokenForWeb(r.Context(), token)
		if err != nil {
			status, key := setupWebError(err)
			h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("token", token), h.translate(w, r, key))
			return
		}
		data := h.setupPageData("token", token)
		data.APISecret = secret
		h.renderErr(w, r, http.StatusOK, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), data, h.translate(w, r, "admin_panel.setup_token_ack_required"))
		return
	}
	if err := h.svc.AcknowledgeSetupAPIToken(r.Context(), token); err != nil {
		status, key := setupWebError(err)
		h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("token", token), h.translate(w, r, key))
		return
	}
	forwarders := config.DNSForwarderPair{}
	var err error
	forwarders.Primary, err = config.ParseDNSForwarderChoice(formValue(r, "dns_forwarder_primary"), formValue(r, "dns_forwarder_primary_endpoint"))
	if err == nil {
		forwarders.Secondary, err = config.ParseDNSForwarderChoice(formValue(r, "dns_forwarder_secondary"), formValue(r, "dns_forwarder_secondary_endpoint"))
	}
	if err != nil {
		data := h.setupPageData("config", token)
		data.PublicOrigin, data.Mode = formValue(r, "public_origin"), formValue(r, "mode")
		data.PrimaryForwarder, data.SecondaryForwarder = formValue(r, "dns_forwarder_primary"), formValue(r, "dns_forwarder_secondary")
		data.PrimaryEndpoint, data.SecondaryEndpoint = formValue(r, "dns_forwarder_primary_endpoint"), formValue(r, "dns_forwarder_secondary_endpoint")
		h.renderErr(w, r, http.StatusBadRequest, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), data, h.translate(w, r, "admin_panel.setup_forwarder_invalid"))
		return
	}
	if err := h.svc.SaveSetupConfig(r.Context(), token, h.config, formValue(r, "application_name"), formValue(r, "public_origin"), formValue(r, "mode"), forwarders); err != nil {
		status, key := setupWebError(err)
		data := h.setupPageData("config", token)
		data.PublicOrigin, data.Mode = formValue(r, "public_origin"), formValue(r, "mode")
		data.PrimaryForwarder, data.SecondaryForwarder = formValue(r, "dns_forwarder_primary"), formValue(r, "dns_forwarder_secondary")
		data.PrimaryEndpoint, data.SecondaryEndpoint = formValue(r, "dns_forwarder_primary_endpoint"), formValue(r, "dns_forwarder_secondary_endpoint")
		h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), data, h.translate(w, r, key))
		return
	}
	h.render(w, r, http.StatusOK, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("security", token))
}

func (h *Handler) setupSecurity(w http.ResponseWriter, r *http.Request) {
	token, ok := h.setupPostToken(w, r)
	if !ok {
		return
	}
	password := r.PostFormValue("backup_password")
	if password != r.PostFormValue("confirm_password") {
		h.renderErr(w, r, http.StatusBadRequest, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("security", token), h.translate(w, r, "admin_panel.setup_password_mismatch"))
		return
	}
	twoFactorChoice := formValue(r, "two_factor")
	if twoFactorChoice != "yes" && twoFactorChoice != "no" {
		h.renderErr(w, r, http.StatusBadRequest, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("security", token), h.translate(w, r, "admin_panel.setup_validation_error"))
		return
	}
	twoFactor := twoFactorChoice == "yes"
	if err := h.svc.SaveSetupSecurity(r.Context(), token, h.config, password, twoFactor); err != nil {
		status, key := setupWebError(err)
		h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("security", token), h.translate(w, r, key))
		return
	}
	step := "services"
	if twoFactor {
		step = "totp_setup"
	}
	h.render(w, r, http.StatusOK, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData(step, token))
}

func (h *Handler) setupTOTPStart(w http.ResponseWriter, r *http.Request) {
	token, ok := h.setupPostToken(w, r)
	if !ok {
		return
	}
	setup, err := h.svc.StartSetupAdminTOTP(r.Context(), token)
	if err != nil {
		status, key := setupWebError(err)
		h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("totp_setup", token), h.translate(w, r, key))
		return
	}
	qrImage, err := adminMFAQRCode(setup.URI)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("totp_setup", token), h.translate(w, r, "admin_panel.setup_save_error"))
		return
	}
	data := h.setupPageData("totp_verify", token)
	data.TOTPSecret, data.TOTPURI, data.TOTPQRCode = setup.Secret, setup.URI, qrImage
	h.render(w, r, http.StatusOK, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), data)
}

func (h *Handler) setupTOTPVerify(w http.ResponseWriter, r *http.Request) {
	token, ok := h.setupPostToken(w, r)
	if !ok {
		return
	}
	result, err := h.svc.ConfirmSetupAdminTOTP(r.Context(), token, formValue(r, "code"))
	if err != nil {
		status, key := setupWebError(err)
		data := h.setupPageData("totp_setup", token)
		if setup, setupErr := h.svc.StartSetupAdminTOTP(r.Context(), token); setupErr == nil {
			data.Step, data.StepNumber, data.TOTPSecret, data.TOTPURI = "totp_verify", 4, setup.Secret, setup.URI
			data.TOTPQRCode, _ = adminMFAQRCode(setup.URI)
		}
		h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), data, h.translate(w, r, key))
		return
	}
	data := h.setupPageData("totp_ack", token)
	data.RecoveryKeys, data.AcknowledgementID = result.RecoveryKeys, result.AcknowledgementID
	h.render(w, r, http.StatusOK, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), data)
}

func (h *Handler) setupTOTPAcknowledge(w http.ResponseWriter, r *http.Request) {
	token, ok := h.setupPostToken(w, r)
	if !ok {
		return
	}
	if formValue(r, "recovery_acknowledged") != "1" {
		h.renderErr(w, r, http.StatusBadRequest, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("totp_ack", token), h.translate(w, r, "admin_panel.setup_recovery_ack_required"))
		return
	}
	if err := h.svc.AcknowledgeSetupAdminRecoveryKeys(r.Context(), token, formValue(r, "acknowledgement_id")); err != nil {
		status, key := setupWebError(err)
		h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("totp_ack", token), h.translate(w, r, key))
		return
	}
	h.render(w, r, http.StatusOK, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("services", token))
}

func (h *Handler) setupServices(w http.ResponseWriter, r *http.Request) {
	token, ok := h.setupPostToken(w, r)
	if !ok {
		return
	}
	if err := h.svc.SaveSetupServices(r.Context(), token, h.config, formValue(r, "https_enabled") == "1", formValue(r, "enable_multi_user") == "1"); err != nil {
		status, key := setupWebError(err)
		h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("services", token), h.translate(w, r, key))
		return
	}
	h.render(w, r, http.StatusOK, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("complete", token))
}

func (h *Handler) setupComplete(w http.ResponseWriter, r *http.Request) {
	token, ok := h.setupPostToken(w, r)
	if !ok {
		return
	}
	account, err := h.svc.CompleteSetupWizard(r.Context(), token)
	if err != nil {
		status, key := setupWebError(err)
		h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("complete", token), h.translate(w, r, key))
		return
	}
	ip := r.RemoteAddr
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	sessionToken, err := h.svc.openSession(r.Context(), account.ID, ip, r.UserAgent())
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), h.setupPageData("complete", ""), h.translate(w, r, "admin_panel.setup_session_error"))
		return
	}
	SetSessionCookie(w, r, h.config, sessionToken, h.isHTTPS)
	h.rotateCSRFCookie(w, r)
	redirect(w, r, h.config.AdminBasePath()+"/")
}

func setupWebError(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalidSetupToken):
		return http.StatusUnauthorized, "admin_panel.setup_token_error"
	case errors.Is(err, ErrSetupStepOrder):
		return http.StatusConflict, "admin_panel.setup_step_order"
	case errors.Is(err, ErrConflict):
		return http.StatusConflict, "admin_panel.setup_account_error"
	case errors.Is(err, user.ErrPasswordLength), errors.Is(err, user.ErrPasswordComposition), errors.Is(err, user.ErrPasswordWhitespace),
		errors.Is(err, user.ErrEmailFormat), errors.Is(err, user.ErrEmailLength), errors.Is(err, user.ErrNameFormat), errors.Is(err, user.ErrNameLength), errors.Is(err, user.ErrNameReserved),
		errors.Is(err, ErrSetupConfigInvalid):
		return http.StatusBadRequest, "admin_panel.setup_validation_error"
	default:
		return http.StatusInternalServerError, "admin_panel.setup_save_error"
	}
}

// logout ends the admin session.
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.currentAdmin(r); !ok {
		if h.isRegularUser != nil && h.isRegularUser(r) {
			redirect(w, r, "/users")
			return
		}
		redirect(w, r, "/server/auth/login")
		return
	}
	if token := h.sessionToken(r); token != "" {
		_ = h.svc.Logout(r.Context(), token)
	}
	ClearSessionCookie(w, r, h.config, h.isHTTPS)
	h.rotateCSRFCookie(w, r)
	redirect(w, r, "/server/auth/login")
}

// dashboard is the admin panel's landing page. It carries out the PART 17
// isolation rule directly: an unauthenticated visitor is sent to the
// shared sign-in surface with no admin-specific hint, a signed-in
// Regular User is sent to their own space and never shown the admin
// login again, and a signed-in Server Admin sees the panel.
func (h *Handler) dashboard(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	data := dashboardData{
		ApplicationName: h.config.Server.ApplicationName,
		Tagline:         h.config.Server.ApplicationTagline,
		Mode:            h.config.Server.Mode,
		Listen:          h.config.Server.Listen,
		Port:            h.config.Server.Port,
	}
	if !h.started.IsZero() {
		data.Uptime = formatUptime(time.Since(h.started))
	}
	h.render(w, r, http.StatusOK, "admindashboard", h.translate(w, r, "admin_panel.dashboard_title"), data)
}

func formatUptime(d time.Duration) string {
	seconds := int64(d.Seconds())
	if seconds < 0 {
		seconds = 0
	}
	days := seconds / 86400
	hours := seconds % 86400 / 3600
	minutes := seconds % 3600 / 60
	return strconv.FormatInt(days, 10) + "d " + strconv.FormatInt(hours, 10) + "h " + strconv.FormatInt(minutes, 10) + "m"
}

// route handles the admin root and rejects undeclared paths after applying
// the same access-control rule as every other admin route.
func (h *Handler) route(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == h.config.AdminBasePath()+"/" {
		h.dashboard(w, r)
		return
	}
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if strings.HasPrefix(r.URL.Path, h.config.AdminBasePath()+"/agents/") {
		h.agentDetailPage(w, r)
		return
	}
	http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
}

// fallback applies admin authentication to unmatched methods and paths,
// then returns a not-found response without exposing route names.
func (h *Handler) fallback(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
}

// settingsPage displays the live application identity and the fields
// that can be changed safely without restarting the listener.
func (h *Handler) settingsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	h.render(w, r, http.StatusOK, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), h.settingsPageData(w, r))
}

func (h *Handler) settingsPageData(w http.ResponseWriter, r *http.Request) settingsData {
	return settingsData{
		OrgTokenMaxExpiry:                       h.config.Server.Orgs.Tokens.MaxExpiry.String(),
		OrgTokenMaxExpirySource:                 h.settingSource(w, r, "org.tokens.max_expiry"),
		OrgTokenMaxExpiryReadOnly:               h.config.SourceReadOnly("org.tokens.max_expiry"),
		PXEMaxUploadBytes:                       h.config.Server.PXE.MaxUploadBytes.String(),
		PXEMaxUploadSource:                      h.settingSource(w, r, "server.pxe.max_upload_bytes"),
		PXEMaxUploadReadOnly:                    h.config.SourceReadOnly("server.pxe.max_upload_bytes"),
		AllowPrivateDNSMigrationTargets:         h.config.DNS.Migration.AllowPrivateTargets,
		AllowPrivateDNSMigrationTargetsSource:   h.settingSource(w, r, "dns.migration.allow_private_targets"),
		AllowPrivateDNSMigrationTargetsReadOnly: h.config.SourceReadOnly("dns.migration.allow_private_targets"),
		RecursionAllowedCIDRs:                   strings.Join(h.config.DNS.Recursion.AllowedCIDRs, "\n"),
		RecursionAllowedCIDRsSource:             h.settingSource(w, r, "dns.recursion.allowed_cidrs"),
		RecursionAllowedCIDRsReadOnly:           h.config.SourceReadOnly("dns.recursion.allowed_cidrs"),
		RecursionAllowAny:                       h.config.DNS.Recursion.AllowAny,
		RecursionAllowAnySource:                 h.settingSource(w, r, "dns.recursion.allow_any"),
		RecursionAllowAnyReadOnly:               h.config.SourceReadOnly("dns.recursion.allow_any"),
		DNSNegativeTrustAnchors:                 formatDNSNegativeTrustAnchors(h.config.DNS.Recursion.NegativeTrustAnchors),
		DNSNegativeTrustAnchorsSource:           h.settingSource(w, r, "dns.recursion.negative_trust_anchors"),
		DNSNegativeTrustAnchorsReadOnly:         h.config.SourceReadOnly("dns.recursion.negative_trust_anchors"),
		DNSDnstapEnabled:                        h.config.DNS.Dnstap.Enabled,
		DNSDnstapEnabledSource:                  h.settingSource(w, r, "dns.dnstap.enabled"),
		DNSDnstapEnabledReadOnly:                h.config.SourceReadOnly("dns.dnstap.enabled"),
		DNSDnstapSocket:                         h.config.DNS.Dnstap.Socket,
		DNSDnstapSocketSource:                   h.settingSource(w, r, "dns.dnstap.socket"),
		DNSDnstapSocketReadOnly:                 h.config.SourceReadOnly("dns.dnstap.socket"),
	}
}

func (h *Handler) settingSource(w http.ResponseWriter, r *http.Request, path string) string {
	if source := h.config.Source(path); source != "" {
		return source
	}
	return h.translate(w, r, "admin_panel.setting_source_default")
}

func (h *Handler) agentsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	agents, err := h.svc.ListAdminAgents(r.Context())
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	data := h.adminAgentListData(w, r, admin, agents)
	data.SigningKeyActions = h.rotateAgentSigningKey != nil && h.revokeAgentSigningKey != nil && h.config.Server.Agents.SigningKey != ""
	if data.SigningKeyActions {
		status, err := h.svc.AdminMFA(r.Context(), admin.ID)
		if err != nil {
			http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
			return
		}
		data.PasskeyReauth = status.PasskeyCount > 0
	}
	switch r.URL.Query().Get("result") {
	case "rotated", "revoked", "reauthentication_failed", "invalid_key", "operation_failed", "invalid_request":
		data.Result = r.URL.Query().Get("result")
	}
	data.RotationKID = r.URL.Query().Get("kid")
	data.PreviousSigningKID = r.URL.Query().Get("previous_kid")
	data.QueuedInstructions, _ = strconv.Atoi(r.URL.Query().Get("agents"))
	h.render(w, r, http.StatusOK, "adminagents", h.translate(w, r, "admin_agents.title"), data)
}

func (h *Handler) agentDetailPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	base := h.config.AdminBasePath() + "/agents/"
	name := strings.TrimPrefix(r.URL.Path, base)
	if name == "" || strings.Contains(name, "/") {
		http.NotFound(w, r)
		return
	}
	agent, err := h.svc.AgentByName(r.Context(), name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	metrics, err := h.svc.AdminAgentMetrics(r.Context(), agent.ID, 20)
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	h.render(w, r, http.StatusOK, "adminagentdetail", agent.Name, h.adminAgentDetailData(w, r, admin, agent, metrics, "", "", ""))
}

func (h *Handler) updateAgentPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_agents.invalid"), http.StatusBadRequest)
		return
	}
	current, err := h.svc.AgentByName(r.Context(), r.PathValue("agent_name"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	tags := []string{}
	for _, tag := range strings.Split(formValue(r, "tags"), ",") {
		if tag = strings.TrimSpace(tag); tag != "" {
			tags = append(tags, tag)
		}
	}
	updated, err := h.svc.UpdateAdminAgent(r.Context(), current.ID, formValue(r, "name"), tags)
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_agents.invalid"), http.StatusBadRequest)
		return
	}
	h.auditAgentEvent(r.Context(), "agent.updated", apiTokenAuth{adminID: admin.ID}, map[string]any{"agent_id": current.ID, "agent_name": updated.Name})
	redirect(w, r, h.config.AdminBasePath()+"/agents/"+url.PathEscape(updated.Name))
}

func (h *Handler) regenerateAgentPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	current, err := h.svc.AgentByName(r.Context(), r.PathValue("agent_name"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	created, err := h.svc.RegenerateAdminAgentToken(r.Context(), current.ID)
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_agents.create_error"), http.StatusInternalServerError)
		return
	}
	h.auditAgentEvent(r.Context(), "agent.token.regenerated", apiTokenAuth{adminID: admin.ID}, map[string]any{"agent_id": current.ID, "token_prefix": security.TokenPrefixDisplay(created.Secret)})
	metrics, err := h.svc.AdminAgentMetrics(r.Context(), current.ID, 20)
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.render(w, r, http.StatusOK, "adminagentdetail", current.Name, h.adminAgentDetailData(w, r, admin, current, metrics, created.Secret, h.agentConnectionCommand(r, created.Secret), h.agentPowerShellConnectionCommand(r, created.Secret)))
}

func (h *Handler) removeAgentPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil || formValue(r, "confirm") != "1" {
		http.Error(w, h.translate(w, r, "admin_agents.confirm_remove"), http.StatusBadRequest)
		return
	}
	current, err := h.svc.AgentByName(r.Context(), r.PathValue("agent_name"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := h.svc.RemoveAdminAgent(r.Context(), current.ID); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	h.auditAgentEvent(r.Context(), "agent.removed", apiTokenAuth{adminID: admin.ID}, map[string]any{"agent_id": current.ID, "agent_name": current.Name})
	redirect(w, r, h.config.AdminBasePath()+"/agents")
}

func (h *Handler) addAgentPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	h.render(w, r, http.StatusOK, "adminagentadd", h.translate(w, r, "admin_agents.add"), struct{ Token *AgentToken }{})
}

func (h *Handler) createAgentPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_agents.invalid"), http.StatusBadRequest)
		return
	}
	tags := []string{}
	for _, tag := range strings.Split(formValue(r, "tags"), ",") {
		if tag = strings.TrimSpace(tag); tag != "" {
			tags = append(tags, tag)
		}
	}
	created, err := h.svc.CreateAgentToken(r.Context(), admin.ID, formValue(r, "name"), tags)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrAgentConflict) {
			status = http.StatusConflict
		}
		http.Error(w, h.translate(w, r, "admin_agents.create_error"), status)
		return
	}
	created.Command = h.agentConnectionCommand(r, created.Secret)
	created.PowerShellCommand = h.agentPowerShellConnectionCommand(r, created.Secret)
	h.auditAgentEvent(r.Context(), "agent.token.created", apiTokenAuth{adminID: admin.ID}, map[string]any{
		"token_id": created.ID, "agent_id": created.AgentID, "agent_name": created.Name,
		"token_prefix": security.TokenPrefixDisplay(created.Secret),
	})
	w.Header().Set("Cache-Control", "no-store")
	h.render(w, r, http.StatusCreated, "adminagentadd", h.translate(w, r, "admin_agents.add"), struct{ Token *AgentToken }{Token: &created})
}

func (h *Handler) agentConnectionCommand(r *http.Request, token string) string {
	serverURL := h.agentConnectionURL(r)
	if serverURL == "" {
		return ""
	}
	return AgentConnectionCommand(serverURL, token)
}

func (h *Handler) agentPowerShellConnectionCommand(r *http.Request, token string) string {
	serverURL := h.agentConnectionURL(r)
	if serverURL == "" {
		return ""
	}
	return AgentPowerShellConnectionCommand(serverURL, token)
}

func (h *Handler) agentConnectionURL(r *http.Request) string {
	origin := redxtserver.RequestBaseURL(r, false)
	if origin == "" {
		return ""
	}
	if h.isHTTPS != nil && h.isHTTPS(r) && strings.HasPrefix(origin, "http://") {
		origin = "https://" + strings.TrimPrefix(origin, "http://")
	}
	if !strings.HasPrefix(origin, "https://") {
		return ""
	}
	return origin + strings.TrimSuffix(h.config.Server.BaseURL, "/")
}

func (h *Handler) adminTokensPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	data, err := h.adminTokensData(r.Context(), admin.ID)
	if err != nil {
		slog.Error("admin token list failed", "error", err)
		h.renderErr(w, r, http.StatusInternalServerError, "admintokens", h.translate(w, r, "tokens.title"), adminTokensData{}, h.translate(w, r, "tokens.load_error"))
		return
	}
	view := h.takeAdminProfileTokenView(w, r, admin.ID)
	data.CreatedToken = view.token
	data.CreatedName = view.name
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	for index := range data.Tokens {
		row := &data.Tokens[index]
		row.CreatedAt = formatAdminAgentTime(row.CreatedAtValue, lang, zone, dateFormat, timeFormat)
		if row.HasExpiresAt {
			row.ExpiresAt = formatAdminAgentTime(row.ExpiresAtValue, lang, zone, dateFormat, timeFormat)
		}
	}
	h.render(w, r, http.StatusOK, "admintokens", h.translate(w, r, "tokens.title"), data)
}

func (h *Handler) adminTokensData(ctx context.Context, adminID int64) (adminTokensData, error) {
	tokens, err := serverstore.New(h.svc.store.db).ListTokens(ctx, string(security.OwnerAdmin), adminID)
	if err != nil {
		return adminTokensData{}, err
	}
	now := time.Now()
	data := adminTokensData{Tokens: make([]adminTokenRow, 0, len(tokens))}
	for _, token := range tokens {
		row := adminTokenRow{
			ID:             token.ID,
			Name:           token.Name,
			Masked:         token.Masked(),
			Scope:          token.Scope,
			CreatedAtValue: token.CreatedAt,
			Revoked:        !token.RevokedAt.IsZero(),
			Expired:        !token.ExpiresAt.IsZero() && !now.Before(token.ExpiresAt),
			RotationDue:    h.tokenRotationDue(token, now),
		}
		if !token.ExpiresAt.IsZero() {
			row.ExpiresAtValue = token.ExpiresAt
			row.HasExpiresAt = true
		}
		data.Tokens = append(data.Tokens, row)
	}
	return data, nil
}

func (h *Handler) tokenRotationDue(token model.Token, now time.Time) bool {
	reminder := h.config.Server.Security.Tokens.RotationReminder.Duration()
	return token.RevokedAt.IsZero() && (token.ExpiresAt.IsZero() || now.Before(token.ExpiresAt)) &&
		reminder > 0 && !token.CreatedAt.IsZero() && now.Sub(token.CreatedAt) >= reminder
}

func adminTokenExpiration(preset, custom string, now time.Time, policy config.SecurityTokens) (time.Time, error) {
	var expiresAt time.Time
	switch preset {
	case "default":
		if policy.DefaultExpiry > 0 {
			expiresAt = now.Add(policy.DefaultExpiry.Duration())
		}
	case "never":
		return time.Time{}, nil
	case "7d":
		expiresAt = now.Add(7 * 24 * time.Hour)
	case "1m":
		expiresAt = now.Add(30 * 24 * time.Hour)
	case "6m":
		expiresAt = now.Add(180 * 24 * time.Hour)
	case "1y":
		expiresAt = now.Add(365 * 24 * time.Hour)
	case "custom":
		var err error
		expiresAt, err = time.ParseInLocation("2006-01-02T15:04", custom, time.Local)
		if err != nil || !expiresAt.After(now) {
			return time.Time{}, errors.New("admin: invalid custom token expiration")
		}
	default:
		return time.Time{}, errors.New("admin: invalid token expiration")
	}
	if !expiresAt.IsZero() && expiresAt.Sub(now) > policy.MaxExpiry.Duration() {
		return time.Time{}, errors.New("admin: token expiration exceeds configured maximum")
	}
	return expiresAt, nil
}

func (h *Handler) renderAdminTokenError(w http.ResponseWriter, r *http.Request, adminID int64, status int, key string) {
	data, err := h.adminTokensData(r.Context(), adminID)
	if err != nil {
		slog.Error("admin token list while rendering error failed", "error", err)
		data = adminTokensData{}
	}
	h.renderErr(w, r, status, "admintokens", h.translate(w, r, "tokens.title"), data, h.translate(w, r, key))
}

func (h *Handler) revokeAdminToken(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderAdminTokenError(w, r, admin.ID, http.StatusBadRequest, "tokens.revoke_error")
		return
	}
	tokenID, err := strconv.ParseInt(r.PathValue("token_id"), 10, 64)
	if err != nil || tokenID < 1 {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	store := serverstore.New(h.svc.store.db)
	token, err := store.TokenByID(r.Context(), tokenID)
	if err != nil || token.OwnerType != string(security.OwnerAdmin) || token.OwnerID != admin.ID {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	if err = store.RevokeToken(r.Context(), tokenID); err != nil {
		slog.Error("admin token revocation failed", "error", err)
		h.renderAdminTokenError(w, r, admin.ID, http.StatusInternalServerError, "tokens.revoke_error")
		return
	}
	h.recordAdminTokenEvent(r, admin, token, "token.revoked", map[string]any{
		"token_prefix": token.Prefix,
		"revoked_by":   admin.Username,
	})
	redirect(w, r, h.config.AdminBasePath()+"/security/tokens?revoked=1")
}

func (h *Handler) rotateAdminTokenPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderAdminTokenError(w, r, admin.ID, http.StatusBadRequest, "tokens.revoke_error")
		return
	}
	tokenID, err := strconv.ParseInt(r.PathValue("token_id"), 10, 64)
	if err != nil || tokenID < 1 {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	store := serverstore.New(h.svc.store.db)
	token, err := store.TokenByID(r.Context(), tokenID)
	if err != nil || token.OwnerType != string(security.OwnerAdmin) || token.OwnerID != admin.ID || !token.RevokedAt.IsZero() || (!token.ExpiresAt.IsZero() && !time.Now().Before(token.ExpiresAt)) {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	secret, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		slog.Error("admin token rotation generation failed", "error", err)
		h.renderAdminTokenError(w, r, admin.ID, http.StatusInternalServerError, "tokens.revoke_error")
		return
	}
	_, err = database.ExecContext(r.Context(), h.svc.store.db, database.TimeoutWrite,
		`UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, last_used_at = NULL, created_at = ? WHERE id = ? AND owner_type = ? AND owner_id = ? AND revoked_at IS NULL`,
		security.HashToken(secret), security.TokenPrefixDisplay(secret), security.TokenLast4(secret), database.FormatTime(time.Now()), token.ID, string(security.OwnerAdmin), admin.ID)
	if err != nil {
		slog.Error("admin token rotation update failed", "token_id", token.ID, "error", err)
		h.renderAdminTokenError(w, r, admin.ID, http.StatusInternalServerError, "tokens.revoke_error")
		return
	}
	h.recordAdminTokenEvent(r, admin, token, "token.revoked", map[string]any{"token_prefix": token.Prefix, "rotated": true})
	rotated := token
	rotated.Prefix = security.TokenPrefixDisplay(secret)
	rotated.Last4 = security.TokenLast4(secret)
	rotated.CreatedAt = time.Now()
	h.recordAdminTokenEvent(r, admin, rotated, "token.created", map[string]any{"token_prefix": rotated.Prefix, "scope": token.Scope, "expires_at": token.ExpiresAt, "rotated": true})
	h.setAdminProfileTokenView(w, r, admin.ID, secret, token.Name)
	redirect(w, r, h.config.AdminBasePath()+"/security/tokens?rotated=1")
}

func (h *Handler) recordAdminTokenEvent(r *http.Request, admin Admin, token model.Token, event string, details map[string]any) {
	encoded, err := json.Marshal(details)
	if err != nil {
		slog.Error("admin token audit details encoding failed", "error", err)
		return
	}
	ip := r.RemoteAddr
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	_, err = database.ExecContext(r.Context(), h.svc.serverDB, database.TimeoutWrite,
		`INSERT INTO audit_log (event, actor_type, actor_id, target_type, target_id, ip_address, details, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, event, "admin", strconv.FormatInt(admin.ID, 10), "token",
		strconv.FormatInt(token.ID, 10), ip, string(encoded), database.FormatTime(time.Now()))
	if err != nil {
		slog.Error("admin token audit write failed", "event", event, "error", err)
	}
}

// sslPage shows and edits TLS and ACME settings without exposing certificate,
// private-key, or DNS credential contents.
func (h *Handler) sslPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	h.renderSSLSettings(w, r, http.StatusOK, "")
}

func (h *Handler) renderSSLSettings(w http.ResponseWriter, r *http.Request, status int, message string) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	settings := h.config.Server.SSL
	providers := ssl.DNSProviderNames()
	sort.Strings(providers)
	selectedProvider := formValue(r, "provider")
	if selectedProvider == "" {
		selectedProvider = r.URL.Query().Get("provider")
	}
	if selectedProvider == "" {
		selectedProvider = settings.LetsEncrypt.DNSProvider
	}
	if !containsString(providers, selectedProvider) {
		selectedProvider = settings.LetsEncrypt.DNSProvider
	}
	credentialNames := make([]string, 0, len(settings.LetsEncrypt.DNSCredentials))
	for name := range settings.LetsEncrypt.DNSCredentials {
		credentialNames = append(credentialNames, name)
	}
	sort.Strings(credentialNames)
	editorNames := append(credentialNames, commonDNSCredentialNames(selectedProvider)...)
	sort.Strings(editorNames)
	editorNames = uniqueStrings(editorNames)
	data := sslSettingsData{
		Enabled:             settings.Enabled,
		HTTPSPort:           h.config.HTTPSPort(),
		CertPath:            settings.Cert,
		KeyPath:             settings.Key,
		MinVersion:          settings.MinVersion,
		ACMEEnabled:         settings.LetsEncrypt.Enabled,
		ACMEEmail:           settings.LetsEncrypt.Email,
		ACMEStaging:         settings.LetsEncrypt.Staging,
		ACMEChallenge:       settings.LetsEncrypt.Challenge,
		DNSProvider:         selectedProvider,
		DNSProviders:        providers,
		DNSCredentialNames:  credentialNames,
		DNSCredentialInputs: editorNames,
		DNSCredentialRows:   []int{1, 2, 3, 4, 5},
	}
	page := h.page(w, r, h.translate(w, r, "admin_ssl.title"), data)
	if status >= http.StatusBadRequest {
		page.Error = message
	} else if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_panel.settings_saved")
	}
	if err := h.templates.Render(w, status, "adminssl", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

// saveSSLSettings validates settings before persisting them to server.yml.
func (h *Handler) saveSSLSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := parseSSLForm(w, r); err != nil {
		h.renderSSLSettings(w, r, http.StatusBadRequest, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	old := h.config.Server.SSL
	candidate := old
	candidate.Enabled = r.PostForm.Has("enabled")
	candidate.Cert = formValue(r, "cert")
	candidate.Key = formValue(r, "key")
	candidate.MinVersion = strings.TrimSpace(r.PostFormValue("min_version"))
	candidate.LetsEncrypt.Enabled = r.PostForm.Has("acme_enabled")
	candidate.LetsEncrypt.Email = formValue(r, "acme_email")
	candidate.LetsEncrypt.Staging = r.PostForm.Has("acme_staging")
	candidate.LetsEncrypt.Challenge = formValue(r, "acme_challenge")
	candidate.LetsEncrypt.DNSProvider = strings.ToLower(formValue(r, "dns_provider"))
	if candidate.LetsEncrypt.DNSProvider != old.LetsEncrypt.DNSProvider {
		candidate.LetsEncrypt.DNSCredentials = nil
	}
	certUpload, certPresent, uploadErr := readUploadedSSLFile(r, "cert_file")
	keyUpload, keyPresent, keyErr := readUploadedSSLFile(r, "key_file")
	if uploadErr != nil || keyErr != nil || certPresent != keyPresent {
		h.renderSSLSettings(w, r, http.StatusBadRequest, h.translate(w, r, "admin_ssl.upload_error"))
		return
	}
	if certPresent {
		certPath, keyPath, uploadDir, err := h.storeUploadedSSLPair(certUpload, keyUpload)
		if err != nil {
			h.renderSSLSettings(w, r, http.StatusBadRequest, h.translate(w, r, "admin_ssl.upload_error"))
			return
		}
		candidate.Cert, candidate.Key = certPath, keyPath
		defer func() {
			if h.config.Server.SSL.Cert != certPath || h.config.Server.SSL.Key != keyPath {
				removeUploadedSSLPair(uploadDir, certPath, keyPath)
			}
		}()
	}
	if candidate.LetsEncrypt.DNSProvider == old.LetsEncrypt.DNSProvider {
		candidate.LetsEncrypt.DNSCredentials = old.LetsEncrypt.DNSCredentials
	}
	if (candidate.Cert == "") != (candidate.Key == "") {
		h.renderSSLSettings(w, r, http.StatusBadRequest, h.translate(w, r, "admin_ssl.cert_key_error"))
		return
	}
	if _, err := ssl.ParseMinVersion(candidate.MinVersion); err != nil {
		h.renderSSLSettings(w, r, http.StatusBadRequest, h.translate(w, r, "admin_ssl.validation_error"))
		return
	}
	challenge, err := ssl.ParseChallenge(candidate.LetsEncrypt.Challenge)
	if err != nil || (candidate.LetsEncrypt.Enabled && strings.TrimSpace(candidate.LetsEncrypt.Email) == "") {
		h.renderSSLSettings(w, r, http.StatusBadRequest, h.translate(w, r, "admin_ssl.validation_error"))
		return
	}
	candidate.LetsEncrypt.Challenge = challenge.String()
	if candidate.LetsEncrypt.DNSProvider != "" && len(candidate.LetsEncrypt.DNSCredentials) > 0 && (candidate.LetsEncrypt.Enabled && challenge == ssl.ChallengeDNS01 || candidate.LetsEncrypt.DNSProvider != old.LetsEncrypt.DNSProvider) {
		if _, err := ssl.NewDNSProvider(candidate.LetsEncrypt.DNSProvider, candidate.LetsEncrypt.DNSCredentials); err != nil {
			message := h.translate(w, r, "admin_ssl.provider_error") + " " + err.Error()
			h.renderSSLSettings(w, r, http.StatusBadRequest, message)
			return
		}
	}
	h.config.Server.SSL = candidate
	if err := h.config.Save(); err != nil {
		h.config.Server.SSL = old
		h.renderSSLSettings(w, r, http.StatusInternalServerError, h.translate(w, r, "admin_panel.settings_save_error"))
		return
	}
	if candidate.LetsEncrypt.DNSProvider != old.LetsEncrypt.DNSProvider {
		if err := database.SetDNSValidatedAt(r.Context(), h.svc.serverDB, time.Time{}); err != nil {
			slog.ErrorContext(r.Context(), "admin DNS validation status clear failed", "error", err)
		}
	}
	redirect(w, r, h.config.AdminBasePath()+"/ssl?saved=1")
}

func (h *Handler) saveDNSCredentials(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderSSLSettings(w, r, http.StatusBadRequest, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	valid, err := security.VerifyPassword(r.PostFormValue("current_password"), admin.PasswordHash)
	if err != nil || !valid {
		h.renderSSLSettings(w, r, http.StatusUnauthorized, h.translate(w, r, "admin_profile.current_password_error"))
		return
	}
	provider := h.config.Server.SSL.LetsEncrypt.DNSProvider
	if provider == "" || !containsString(ssl.DNSProviderNames(), provider) {
		h.renderSSLSettings(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_ssl.provider_error"))
		return
	}
	old := h.config.Server.SSL.LetsEncrypt.DNSCredentials
	credentials := make(map[string]string, len(old)+len(r.PostForm))
	if !r.PostForm.Has("clear") {
		for name, value := range old {
			credentials[name] = value
		}
		for key, values := range r.PostForm {
			if !strings.HasPrefix(key, "credential_") || len(values) == 0 {
				continue
			}
			name := strings.TrimPrefix(key, "credential_")
			value := values[0]
			if !validCredentialVariable(name) || len(value) > 4096 {
				h.renderSSLSettings(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_ssl.credential_error"))
				return
			}
			if value != "" {
				credentials[name] = value
			}
		}
		seen := make(map[string]struct{})
		for index := 1; index <= 5; index++ {
			name := strings.TrimSpace(r.PostFormValue("credential_name_" + strconv.Itoa(index)))
			value := r.PostFormValue("credential_value_" + strconv.Itoa(index))
			if name == "" && value == "" {
				continue
			}
			if !validCredentialVariable(name) || len(value) > 4096 {
				h.renderSSLSettings(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_ssl.credential_error"))
				return
			}
			if _, duplicate := seen[name]; duplicate {
				h.renderSSLSettings(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_ssl.credential_error"))
				return
			}
			seen[name] = struct{}{}
			if value != "" {
				credentials[name] = value
			}
		}
	}
	if err := validateDNSCredentialNames(credentials); err != nil {
		h.renderSSLSettings(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_ssl.credential_error"))
		return
	}
	if len(credentials) > 0 {
		if _, err := ssl.NewDNSProvider(provider, credentials); err != nil {
			message := h.translate(w, r, "admin_ssl.provider_error")
			if variables := ssl.DNSProviderVariableNames(err); len(variables) > 0 {
				message += ": " + strings.Join(variables, ", ")
			}
			h.renderSSLSettings(w, r, http.StatusUnprocessableEntity, message)
			return
		}
	}
	if mapsEqual(old, credentials) {
		redirect(w, r, h.config.AdminBasePath()+"/ssl?saved=1")
		return
	}
	h.config.Server.SSL.LetsEncrypt.DNSCredentials = credentials
	if err := h.config.Save(); err != nil {
		h.config.Server.SSL.LetsEncrypt.DNSCredentials = old
		h.renderSSLSettings(w, r, http.StatusInternalServerError, h.translate(w, r, "admin_panel.settings_save_error"))
		return
	}
	if err := database.SetDNSValidatedAt(r.Context(), h.svc.serverDB, time.Time{}); err != nil {
		slog.ErrorContext(r.Context(), "admin DNS validation status clear failed", "error", err)
	}
	if h.audit != nil {
		names := make([]string, 0, len(credentials)+len(old))
		for name, value := range credentials {
			if old[name] != value {
				names = append(names, name)
			}
		}
		for name := range old {
			if _, exists := credentials[name]; !exists {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		h.audit("config.updated", admin.Username, map[string]any{"variables": names}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/ssl?saved=1")
}

func validateDNSCredentialNames(credentials map[string]string) error {
	for name := range credentials {
		if !validCredentialVariable(name) {
			return errors.New("DNS credential variable is not known for provider")
		}
	}
	return nil
}

func mapsEqual(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}

const (
	maxSSLFormBytes   = 8 << 20
	maxSSLUploadBytes = 4 << 20
)

func parseSSLForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxSSLFormBytes)
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return err
	}
	if mediaType == "multipart/form-data" {
		if err := r.ParseMultipartForm(maxSSLFormBytes); err != nil {
			return err
		}
		return nil
	}
	if mediaType != "application/x-www-form-urlencoded" {
		return errors.New("unsupported SSL form content type")
	}
	return r.ParseForm()
}

func readUploadedSSLFile(r *http.Request, field string) ([]byte, bool, error) {
	if r.MultipartForm == nil {
		return nil, false, nil
	}
	file, _, err := r.FormFile(field)
	if errors.Is(err, http.ErrMissingFile) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxSSLUploadBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) == 0 || len(data) > maxSSLUploadBytes {
		return nil, false, errors.New("SSL upload has an invalid size")
	}
	return data, true, nil
}

func (h *Handler) storeUploadedSSLPair(certPEM, keyPEM []byte) (string, string, string, error) {
	root := h.sslRoot
	if root == "" {
		root = filepath.Join(filepath.Dir(h.config.Path()), "ssl")
	}
	uploadRoot := filepath.Join(root, "uploads")
	if err := os.MkdirAll(uploadRoot, 0o700); err != nil {
		return "", "", "", err
	}
	info, err := os.Lstat(uploadRoot)
	if err != nil {
		return "", "", "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", "", "", errors.New("SSL upload directory is not a private directory")
	}
	uploadDir, err := os.MkdirTemp(uploadRoot, "pair-")
	if err != nil {
		return "", "", "", err
	}
	certPath := filepath.Join(uploadDir, "fullchain.pem")
	keyPath := filepath.Join(uploadDir, "privkey.pem")
	cleanup := func(err error) (string, string, string, error) {
		removeUploadedSSLPair(uploadDir, certPath, keyPath)
		return "", "", "", err
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return cleanup(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return cleanup(err)
	}
	if _, err := ssl.ParseCandidate(ssl.Candidate{Source: ssl.SourceLocal, Dir: uploadDir, CertFile: certPath, KeyFile: keyPath}); err != nil {
		return cleanup(err)
	}
	return certPath, keyPath, uploadDir, nil
}

func removeUploadedSSLPair(uploadDir, certPath, keyPath string) {
	_ = os.Remove(certPath)
	_ = os.Remove(keyPath)
	_ = os.Remove(uploadDir)
}

func validCredentialVariable(name string) bool {
	if name == "" || name[0] < 'A' || name[0] > 'Z' {
		return false
	}
	for _, char := range name[1:] {
		if (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '_' {
			return false
		}
	}
	return true
}

func commonDNSCredentialNames(provider string) []string {
	switch provider {
	case "cloudflare":
		return []string{"CF_DNS_API_TOKEN", "CF_API_EMAIL", "CF_API_KEY"}
	case "route53":
		return []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"}
	case "digitalocean":
		return []string{"DO_AUTH_TOKEN"}
	case "godaddy":
		return []string{"GODADDY_API_KEY", "GODADDY_API_SECRET"}
	case "namecheap":
		return []string{"NAMECHEAP_API_USER", "NAMECHEAP_API_KEY"}
	case "rfc2136", "dnsupdate":
		return []string{"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"}
	default:
		return nil
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func uniqueStrings(values []string) []string {
	result := values[:0]
	for _, value := range values {
		if len(result) == 0 || result[len(result)-1] != value {
			result = append(result, value)
		}
	}
	return result
}

func parseCIDRLines(value string) []string {
	lines := strings.Split(value, "\n")
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		if line = strings.TrimSpace(line); line != "" {
			result = append(result, line)
		}
	}
	return result
}

func formatDNSNegativeTrustAnchors(values []config.DNSNegativeTrustAnchor) string {
	lines := make([]string, 0, len(values))
	for _, value := range values {
		lines = append(lines, strings.Join([]string{value.Zone, value.CreatedAt, value.ExpiresAt, value.Reason}, "|"))
	}
	return strings.Join(lines, "\n")
}

func parseDNSNegativeTrustAnchors(value string, now time.Time) ([]config.DNSNegativeTrustAnchor, error) {
	values := make([]config.DNSNegativeTrustAnchor, 0)
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 4)
		if len(parts) != 4 {
			return nil, fmt.Errorf("each DNSSEC exception must contain zone, creation time, expiry, and reason")
		}
		values = append(values, config.DNSNegativeTrustAnchor{
			Zone: strings.TrimSpace(parts[0]), CreatedAt: strings.TrimSpace(parts[1]),
			ExpiresAt: strings.TrimSpace(parts[2]), Reason: strings.TrimSpace(parts[3]),
		})
	}
	return config.ValidateDNSNegativeTrustAnchors(values, now)
}

// saveSettings applies the editable application identity fields and
// persists them to the resolved server.yml file.
func (h *Handler) saveSettings(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), h.settingsPageData(w, r), h.translate(w, r, "admin_panel.form_error"))
		return
	}
	pxeMaxUpload := h.config.Server.PXE.MaxUploadBytes
	_, pxeMaxUploadSubmitted := r.PostForm["pxe_max_upload_bytes"]
	if !h.config.SourceReadOnly("server.pxe.max_upload_bytes") && pxeMaxUploadSubmitted {
		parsed, parseErr := config.ParseByteSize(strings.TrimSpace(r.PostFormValue("pxe_max_upload_bytes")))
		if parseErr != nil || parsed <= 0 {
			data := h.settingsPageData(w, r)
			data.PXEMaxUploadBytes = strings.TrimSpace(r.PostFormValue("pxe_max_upload_bytes"))
			h.renderErr(w, r, http.StatusBadRequest, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), data, h.translate(w, r, "admin_panel.settings_validation_error"))
			return
		}
		pxeMaxUpload = config.ByteSize(parsed)
	}
	orgTokenMaxExpiry := h.config.Server.Orgs.Tokens.MaxExpiry
	_, orgTokenMaxExpirySubmitted := r.PostForm["org_tokens_max_expiry"]
	if !h.config.SourceReadOnly("org.tokens.max_expiry") && orgTokenMaxExpirySubmitted {
		parsed, parseErr := config.ParseDuration(strings.TrimSpace(r.PostFormValue("org_tokens_max_expiry")))
		if parseErr != nil || parsed < 24*time.Hour || parsed > 10*365*24*time.Hour {
			data := h.settingsPageData(w, r)
			data.OrgTokenMaxExpiry = strings.TrimSpace(r.PostFormValue("org_tokens_max_expiry"))
			h.renderErr(w, r, http.StatusBadRequest, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), data, h.translate(w, r, "admin_panel.settings_validation_error"))
			return
		}
		orgTokenMaxExpiry = config.Duration(parsed)
	}
	allowPrivateMigrationTargets := h.config.DNS.Migration.AllowPrivateTargets
	if !h.config.SourceReadOnly("dns.migration.allow_private_targets") {
		allowPrivateMigrationTargets = r.PostFormValue("allow_private_dns_migration_targets") == "on"
	}
	recursionCIDRs := append([]string(nil), h.config.DNS.Recursion.AllowedCIDRs...)
	if !h.config.SourceReadOnly("dns.recursion.allowed_cidrs") {
		if submitted, ok := r.PostForm["dns_recursion_allowed_cidrs"]; ok {
			recursionCIDRs = parseCIDRLines(r.PostFormValue("dns_recursion_allowed_cidrs"))
			if err := config.ValidateDNSRecursionCIDRs(recursionCIDRs); err != nil {
				data := h.settingsPageData(w, r)
				data.RecursionAllowedCIDRs = strings.TrimSpace(submitted[0])
				h.renderErr(w, r, http.StatusBadRequest, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), data, h.translate(w, r, "admin_panel.settings_validation_error"))
				return
			}
		}
	}
	recursionAllowAny := h.config.DNS.Recursion.AllowAny
	if !h.config.SourceReadOnly("dns.recursion.allow_any") {
		recursionAllowAny = r.PostFormValue("dns_recursion_allow_any") == "on"
	}
	negativeTrustAnchors := append([]config.DNSNegativeTrustAnchor(nil), h.config.DNS.Recursion.NegativeTrustAnchors...)
	if !h.config.SourceReadOnly("dns.recursion.negative_trust_anchors") {
		if submitted, ok := r.PostForm["dnssec_negative_trust_anchors"]; ok {
			parsed, err := parseDNSNegativeTrustAnchors(strings.TrimSpace(submitted[0]), time.Now().UTC())
			if err != nil {
				data := h.settingsPageData(w, r)
				data.DNSNegativeTrustAnchors = strings.TrimSpace(submitted[0])
				h.renderErr(w, r, http.StatusBadRequest, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), data, h.translate(w, r, "admin_panel.settings_validation_error"))
				return
			}
			negativeTrustAnchors = parsed
		}
	}
	dnstap := h.config.DNS.Dnstap
	if !h.config.SourceReadOnly("dns.dnstap.enabled") {
		dnstap.Enabled = r.PostFormValue("dns_dnstap_enabled") == "on"
	}
	if !h.config.SourceReadOnly("dns.dnstap.socket") {
		if submitted, ok := r.PostForm["dns_dnstap_socket"]; ok {
			validated, err := config.ValidateDNSDnstapSocket(submitted[0])
			if err != nil {
				data := h.settingsPageData(w, r)
				data.DNSDnstapSocket = strings.TrimSpace(submitted[0])
				h.renderErr(w, r, http.StatusBadRequest, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), data, h.translate(w, r, "admin_panel.settings_validation_error"))
				return
			}
			dnstap.Socket = validated
		}
	}
	oldPXEMaxUpload := h.config.Server.PXE.MaxUploadBytes
	oldOrgTokenMaxExpiry := h.config.Server.Orgs.Tokens.MaxExpiry
	oldAllowPrivateMigrationTargets := h.config.DNS.Migration.AllowPrivateTargets
	oldRecursion := h.config.DNS.Recursion
	oldDnstap := h.config.DNS.Dnstap
	h.config.Server.PXE.MaxUploadBytes = pxeMaxUpload
	h.config.Server.Orgs.Tokens.MaxExpiry = orgTokenMaxExpiry
	h.config.DNS.Migration.AllowPrivateTargets = allowPrivateMigrationTargets
	h.config.DNS.Recursion.AllowedCIDRs = recursionCIDRs
	h.config.DNS.Recursion.AllowAny = recursionAllowAny
	h.config.DNS.Recursion.NegativeTrustAnchors = negativeTrustAnchors
	h.config.DNS.Dnstap = dnstap
	if err := h.config.Save(); err != nil {
		h.config.Server.PXE.MaxUploadBytes = oldPXEMaxUpload
		h.config.Server.Orgs.Tokens.MaxExpiry = oldOrgTokenMaxExpiry
		h.config.DNS.Migration.AllowPrivateTargets = oldAllowPrivateMigrationTargets
		h.config.DNS.Recursion = oldRecursion
		h.config.DNS.Dnstap = oldDnstap
		h.renderErr(w, r, http.StatusInternalServerError, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), h.settingsPageData(w, r), h.translate(w, r, "admin_panel.settings_save_error"))
		return
	}
	if h.audit != nil {
		h.audit("config.updated", admin.Username, map[string]any{
			"variables":                     []string{"org.tokens.max_expiry", "server.pxe.max_upload_bytes", "dns.migration.allow_private_targets", "dns.recursion.allowed_cidrs", "dns.recursion.allow_any", "dns.recursion.negative_trust_anchors", "dns.dnstap.enabled", "dns.dnstap.socket"},
			"dnssec_negative_trust_anchors": negativeTrustAnchors,
		}, true)
	}
	if h.dnsRecursionPolicyChanged != nil {
		h.dnsRecursionPolicyChanged(h.config.DNS.Recursion)
	}
	if h.dnsDnstapSettingsChanged != nil {
		h.dnsDnstapSettingsChanged(h.config.DNS.Dnstap)
	}
	redirect(w, r, h.config.AdminBasePath()+"/settings?saved=1")
}

// infoPage shows non-secret runtime and configuration identity fields.
func (h *Handler) infoPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	h.render(w, r, http.StatusOK, "admininfo", h.translate(w, r, "admin_panel.info_title"), infoData{
		ApplicationName: h.config.Server.ApplicationName,
		Mode:            h.config.Server.Mode,
		Listen:          h.config.Server.Listen,
		Port:            h.config.Server.Port,
		APIVersion:      h.config.Server.APIVersion,
		ConfigPath:      h.config.Path(),
	})
}

// appearance persists the admin's theme choice in a scoped cookie.
func (h *Handler) appearance(w http.ResponseWriter, r *http.Request) {
	current, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		redirect(w, r, h.config.AdminBasePath()+"/")
		return
	}
	theme := strings.TrimSpace(r.PostFormValue("theme"))
	if theme != "dark" && theme != "light" && theme != "auto" {
		http.Error(w, h.translate(w, r, "admin_panel.bad_request"), http.StatusBadRequest)
		return
	}
	prefs, err := h.svc.Preferences(r.Context(), current.ID)
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	prefs.Theme = theme
	if err := h.svc.SavePreferences(r.Context(), current.ID, prefs); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "admin_theme", Value: theme, Path: h.config.AdminBasePath(),
		MaxAge: 365 * 24 * 60 * 60, HttpOnly: true,
		Secure:   h.cookieSecure(h.config.Server.Session.Secure, r),
		SameSite: http.SameSiteLaxMode,
	})
	target := r.PostFormValue("return_to")
	base := h.config.AdminBasePath()
	if target != base && target != base+"/" && !strings.HasPrefix(target, base+"/") {
		target = base + "/"
	}
	redirect(w, r, target)
}

// requireAdmin enforces the PART 17 route isolation for every protected
// admin surface.
func (h *Handler) requireAdmin(w http.ResponseWriter, r *http.Request) (Admin, bool) {
	if found, ok := h.currentAdmin(r); ok {
		if !h.adminMFAPolicySatisfied(w, r, found) {
			return Admin{}, false
		}
		return found, true
	}
	if h.isRegularUser != nil && h.isRegularUser(r) {
		redirect(w, r, "/users")
		return Admin{}, false
	}
	redirect(w, r, "/server/auth/login")
	return Admin{}, false
}

func (h *Handler) adminMFAPolicySatisfied(w http.ResponseWriter, r *http.Request, account Admin) bool {
	policy := h.config.Server.Security.MFA
	if !policy.Enabled {
		return true
	}
	status, err := h.svc.AdminMFA(r.Context(), account.ID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return false
	}
	allowed := false
	for _, method := range policy.Methods {
		switch method {
		case "totp":
			allowed = allowed || status.TOTPEnabled
		case "passkey":
			allowed = allowed || status.PasskeyCount > 0
		}
	}
	if allowed {
		return true
	}
	setupPath := h.config.AdminBasePath() + "/" + account.Username + "/profile/security"
	if r.URL.Path == setupPath || strings.HasPrefix(r.URL.Path, setupPath+"/") {
		return true
	}
	if strings.HasPrefix(r.URL.Path, h.config.APIBasePath()) || strings.Contains(r.Header.Get("Accept"), "application/json") {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return false
	}
	redirect(w, r, setupPath)
	return false
}

// parseForm reads a bounded form body.
func parseForm(r *http.Request) error {
	r.Body = http.MaxBytesReader(nil, r.Body, maxFormBytes)
	return r.ParseForm()
}

// maxFormBytes bounds a request body. A setup form is a few hundred
// bytes; anything larger is either a mistake or an attempt to make the
// server allocate on a caller's behalf.
const maxFormBytes = 1 << 20

// formValue returns a trimmed form field.
func formValue(r *http.Request, name string) string {
	return strings.TrimSpace(r.PostFormValue(name))
}

type settingsData struct {
	OrgTokenMaxExpiry                       string
	OrgTokenMaxExpirySource                 string
	OrgTokenMaxExpiryReadOnly               bool
	PXEMaxUploadBytes                       string
	PXEMaxUploadSource                      string
	PXEMaxUploadReadOnly                    bool
	AllowPrivateDNSMigrationTargets         bool
	AllowPrivateDNSMigrationTargetsSource   string
	AllowPrivateDNSMigrationTargetsReadOnly bool
	RecursionAllowedCIDRs                   string
	RecursionAllowedCIDRsSource             string
	RecursionAllowedCIDRsReadOnly           bool
	RecursionAllowAny                       bool
	RecursionAllowAnySource                 string
	RecursionAllowAnyReadOnly               bool
	DNSNegativeTrustAnchors                 string
	DNSNegativeTrustAnchorsSource           string
	DNSNegativeTrustAnchorsReadOnly         bool
	DNSDnstapEnabled                        bool
	DNSDnstapEnabledSource                  string
	DNSDnstapEnabledReadOnly                bool
	DNSDnstapSocket                         string
	DNSDnstapSocketSource                   string
	DNSDnstapSocketReadOnly                 bool
}

type adminTokenRow struct {
	ID             int64
	Name           string
	Masked         string
	Scope          string
	CreatedAtValue time.Time
	ExpiresAtValue time.Time
	CreatedAt      adminAgentTimeView
	ExpiresAt      adminAgentTimeView
	HasExpiresAt   bool
	Revoked        bool
	Expired        bool
	RotationDue    bool
}

type adminTokensData struct {
	Tokens       []adminTokenRow
	CreatedToken string
	CreatedName  string
}

type sslSettingsData struct {
	Enabled             bool
	HTTPSPort           int
	CertPath            string
	KeyPath             string
	MinVersion          string
	ACMEEnabled         bool
	ACMEEmail           string
	ACMEStaging         bool
	ACMEChallenge       string
	DNSProvider         string
	DNSProviders        []string
	DNSCredentialNames  []string
	DNSCredentialInputs []string
	DNSCredentialRows   []int
}

type infoData struct {
	ApplicationName string
	Mode            string
	Listen          string
	Port            int
	APIVersion      string
	ConfigPath      string
}
