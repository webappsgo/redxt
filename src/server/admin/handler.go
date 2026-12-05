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

	"github.com/webappsgo/redxt/src/blocklist"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
	"github.com/webappsgo/redxt/src/ssl"
	"github.com/webappsgo/redxt/src/update"
	"github.com/webappsgo/redxt/src/user"
)

//go:embed admin.css
var adminCSS []byte

//go:embed admin.js
var adminJS []byte

// csrfTokenLength is the length of a freshly minted double-submit token.
const csrfTokenLength = 32

// Options configures a Handler.
type Options struct {
	// Service is the PART 17 admin account lifecycle.
	Service *Service
	// Backups provides the verified backup lifecycle shown by the admin panel.
	Backups BackupManager
	// Config is the live configuration, read per request so a runtime
	// change to the admin path or cookie settings takes effect at once.
	Config *config.Config
	// GeoIPDatabases returns the installed fixed-source database metadata.
	GeoIPDatabases func() []GeoIPDatabaseState
	// GeoIPPolicyChanged applies a persisted policy to the live lookup service.
	GeoIPPolicyChanged func(config.GeoIP)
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
	// ResolveOrigin returns the trusted request scheme and canonical origin.
	ResolveOrigin func(*http.Request) (string, string)
	// AfterRestore queues a verified restore to run after listeners and
	// database handles have been shut down.
	AfterRestore func(func() error) bool
	// Started is the process start time used for the dashboard uptime.
	Started time.Time
	// Scheduler exposes the live scheduler after startup has registered its tasks.
	Scheduler func() *scheduler.Scheduler
	// Audit records security relevant administrative actions.
	Audit func(event, actor string, details map[string]any, success bool)
	// FQDN returns the configured runtime server name for defaults and templates.
	FQDN func() string
	// Updates performs the verified PART 23 update check and installation flow.
	Updates UpdateRunner
	// BinaryPath is the resolved path of the running server executable.
	BinaryPath string
	// ServiceName is the service identifier used when restarting after installation.
	ServiceName string
	// DataDir is the resolved data directory used for update attempt markers.
	DataDir string
	// SecurityDB is the application database holding coordinated disclosure reports.
	SecurityDB *database.DB
	// DecryptSecurityValue opens AES-encrypted disclosure records for an authenticated admin.
	DecryptSecurityValue func(string) (string, error)
	// DecryptSecurityReport opens PGP-encrypted report bodies using the stored installation secret.
	DecryptSecurityReport func(context.Context, string) (string, error)
	SecurityNotify        func(context.Context, string, string, string, string) error
	SecurityEvent         func(string, map[string]any)
	SecurityPGPMetadata   func(context.Context) (string, time.Time, time.Time, bool, error)
	SecurityPGPPublic     func(context.Context) (string, error)
	GenerateSecurityPGP   func(context.Context, string) error
	RotateSecurityPGP     func(context.Context, string) error
	RepublishSecurityPGP  func(context.Context) error
	ExportSecurityPGP     func(context.Context) (string, error)
	ImportSecurityPGP     func(context.Context, string, string, bool) (bool, error)
	DeleteSecurityPGP     func(context.Context) error
}

// Handler serves the admin panel's server-rendered surface.
type Handler struct {
	svc                   *Service
	backups               BackupManager
	config                *config.Config
	geoIPDatabases        func() []GeoIPDatabaseState
	geoIPPolicyChanged    func(config.GeoIP)
	blocklists            *blocklist.Manager
	reloadBlocklists      func()
	retireBlocklistSource func(string) error
	sslRoot               string
	logRoot               string
	templates             *template.Set
	isRegularUser         func(*http.Request) bool
	isHTTPS               func(*http.Request) bool
	clientIP              func(*http.Request) string
	resolveOrigin         func(*http.Request) (string, string)
	afterRestore          func(func() error) bool
	started               time.Time
	scheduler             func() *scheduler.Scheduler
	audit                 func(event, actor string, details map[string]any, success bool)
	fqdn                  func() string
	updates               UpdateRunner
	binaryPath            string
	serviceName           string
	dataDir               string
	securityDB            *database.DB
	decryptSecurityValue  func(string) (string, error)
	decryptSecurityReport func(context.Context, string) (string, error)
	securityNotify        func(context.Context, string, string, string, string) error
	securityEvent         func(string, map[string]any)
	securityPGPMetadata   func(context.Context) (string, time.Time, time.Time, bool, error)
	securityPGPPublic     func(context.Context) (string, error)
	generateSecurityPGP   func(context.Context, string) error
	rotateSecurityPGP     func(context.Context, string) error
	republishSecurityPGP  func(context.Context) error
	exportSecurityPGP     func(context.Context) (string, error)
	importSecurityPGP     func(context.Context, string, string, bool) (bool, error)
	deleteSecurityPGP     func(context.Context) error
	privateExportMu       sync.Mutex
	privateExportTimes    map[int64]time.Time
}

// New returns a Handler.
func New(opts Options) (*Handler, error) {
	if opts.Service == nil {
		return nil, errors.New("admin: service is required")
	}
	if opts.Config == nil {
		return nil, errors.New("admin: config is required")
	}
	if opts.Updates == nil {
		opts.Updates = update.NewClient()
	}
	return &Handler{
		svc:                   opts.Service,
		backups:               opts.Backups,
		config:                opts.Config,
		geoIPDatabases:        opts.GeoIPDatabases,
		geoIPPolicyChanged:    opts.GeoIPPolicyChanged,
		blocklists:            opts.Blocklists,
		reloadBlocklists:      opts.ReloadBlocklists,
		retireBlocklistSource: opts.RetireBlocklistSource,
		sslRoot:               opts.SSLRoot,
		logRoot:               opts.LogRoot,
		templates:             opts.Templates,
		isRegularUser:         opts.IsRegularUser,
		isHTTPS:               opts.IsHTTPS,
		clientIP:              opts.ClientIP,
		resolveOrigin:         opts.ResolveOrigin,
		afterRestore:          opts.AfterRestore,
		started:               opts.Started,
		scheduler:             opts.Scheduler,
		audit:                 opts.Audit,
		fqdn:                  opts.FQDN,
		updates:               opts.Updates,
		binaryPath:            opts.BinaryPath,
		serviceName:           opts.ServiceName,
		dataDir:               opts.DataDir,
		securityDB:            opts.SecurityDB,
		decryptSecurityValue:  opts.DecryptSecurityValue,
		decryptSecurityReport: opts.DecryptSecurityReport,
		securityNotify:        opts.SecurityNotify,
		securityEvent:         opts.SecurityEvent,
		securityPGPMetadata:   opts.SecurityPGPMetadata,
		securityPGPPublic:     opts.SecurityPGPPublic,
		generateSecurityPGP:   opts.GenerateSecurityPGP,
		rotateSecurityPGP:     opts.RotateSecurityPGP,
		republishSecurityPGP:  opts.RepublishSecurityPGP,
		exportSecurityPGP:     opts.ExportSecurityPGP,
		importSecurityPGP:     opts.ImportSecurityPGP,
		deleteSecurityPGP:     opts.DeleteSecurityPGP,
		privateExportTimes:    make(map[int64]time.Time),
	}, nil
}

// Web returns the admin panel, mounted under the configured admin path.
//
// The base path is read once at construction so the mux's registered
// patterns are fixed for the lifetime of this handler; a change to
// server.admin_path takes effect on the next process restart, which
// matches how every other init-only setting in PART 5 behaves.
func (h *Handler) Web() http.Handler {
	base := h.config.AdminBasePath()
	mux := http.NewServeMux()

	mux.HandleFunc("GET "+base+"/setup", h.setupPage)
	mux.HandleFunc("POST "+base+"/setup", h.setup)
	mux.HandleFunc("POST "+base+"/logout", h.logout)
	mux.HandleFunc("POST "+base+"/appearance", h.appearance)
	mux.HandleFunc("GET "+base+"/{admin_username}/preferences", h.preferencesPage)
	mux.HandleFunc("POST "+base+"/{admin_username}/preferences", h.savePreferences)
	mux.HandleFunc("GET "+base+"/{admin_username}/notifications", h.notificationsPage)
	mux.HandleFunc("POST "+base+"/{admin_username}/notifications/{notification_id}/read", h.markNotificationRead)
	mux.HandleFunc("POST "+base+"/{admin_username}/notifications/read-all", h.markAllNotificationsRead)
	mux.HandleFunc("POST "+base+"/{admin_username}/notifications/clear", h.clearNotifications)
	mux.HandleFunc("GET "+base+"/{admin_username}/profile", h.profilePage)
	mux.HandleFunc("GET "+base+"/{admin_username}/profile/security", h.profileSecurityPage)
	mux.HandleFunc("GET "+base+"/{admin_username}/profile/security/passkey.js", h.profilePasskeyScript)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/password", h.changePasswordPage)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/totp/setup", h.profileTOTPSetup)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/passkey/setup", h.profilePasskeySetup)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/passkey/register", h.profilePasskeyRegister)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/passkey/{passkey_id}/rename", h.profilePasskeyRename)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/passkey/{passkey_id}/revoke", h.profilePasskeyRevoke)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/totp/enable", h.profileTOTPEnable)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/totp/disable", h.profileTOTPDisable)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/totp/recovery-keys", h.profileTOTPRecoveryKeys)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/recovery-keys/ack", h.profileMFAAcknowledge)
	mux.HandleFunc("GET "+base+"/{admin_username}/profile/security/pgp", h.securityPGPProfilePage)
	mux.HandleFunc("POST "+base+"/{admin_username}/profile/security/pgp", h.saveSecurityPGPProfile)
	mux.HandleFunc("GET "+base+"/settings", h.settingsPage)
	mux.HandleFunc("POST "+base+"/settings", h.saveSettings)
	mux.HandleFunc("GET "+base+"/pages/help", h.helpPagesPage)
	mux.HandleFunc("POST "+base+"/pages/help", h.saveHelpPages)
	mux.HandleFunc("GET "+base+"/pages", h.pageEditorsPage)
	mux.HandleFunc("GET "+base+"/privacy", h.privacySettingsPage)
	mux.HandleFunc("GET "+base+"/network/blocklists", h.blocklistPage)
	mux.HandleFunc("POST "+base+"/network/blocklists/settings", h.saveBlocklistPageSettings)
	mux.HandleFunc("POST "+base+"/network/blocklists/sources", h.addBlocklistPageSource)
	mux.HandleFunc("POST "+base+"/network/blocklists/sources/{id}/enabled", h.toggleBlocklistPageSource)
	mux.HandleFunc("POST "+base+"/network/blocklists/sources/{id}/remove", h.removeBlocklistPageSource)
	mux.HandleFunc("POST "+base+"/network/blocklists/sources/{id}/update", h.updateBlocklistPageSource)
	mux.HandleFunc("POST "+base+"/network/blocklists/update", h.updateBlocklistPageSources)
	mux.HandleFunc("POST "+base+"/network/blocklists/check", h.checkBlocklistPageIP)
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
	mux.HandleFunc("GET "+base+"/update", h.updatesPage)
	mux.HandleFunc("POST "+base+"/updates/save", h.saveUpdateSettings)
	mux.HandleFunc("POST "+base+"/update/save", h.saveUpdateSettings)
	mux.HandleFunc("POST "+base+"/updates/check", h.checkForUpdates)
	mux.HandleFunc("POST "+base+"/update/check", h.checkForUpdates)
	mux.HandleFunc("POST "+base+"/updates/install", h.installUpdate)
	mux.HandleFunc("POST "+base+"/update/install", h.installUpdate)
	mux.HandleFunc("GET "+base+"/scheduler", h.schedulerPage)
	mux.HandleFunc("POST "+base+"/scheduler/update", h.updateScheduledTask)
	mux.HandleFunc("POST "+base+"/scheduler/run", h.runScheduledTask)
	mux.HandleFunc("GET "+base+"/logs", h.logsPage)
	mux.HandleFunc("GET "+base+"/logs/audit", h.logsPage)
	mux.HandleFunc("GET "+base+"/logs/download", h.downloadLog)
	mux.HandleFunc("POST "+base+"/logs/clear", h.clearLog)
	mux.HandleFunc("GET "+base+"/email", h.emailPage)
	mux.HandleFunc("POST "+base+"/email", h.saveEmailSettings)
	mux.HandleFunc("POST "+base+"/email/test", h.sendTestEmail)
	mux.HandleFunc("GET "+base+"/email/templates", h.emailTemplatesPage)
	mux.HandleFunc("GET "+base+"/email/templates/{name}", h.editEmailTemplatePage)
	mux.HandleFunc("POST "+base+"/email/templates/save", h.saveEmailTemplate)
	mux.HandleFunc("POST "+base+"/email/templates/preview", h.previewEmailTemplate)
	mux.HandleFunc("POST "+base+"/email/templates/reset", h.resetEmailTemplate)
	mux.HandleFunc("POST "+base+"/email/templates/test", h.sendTemplateTest)
	mux.HandleFunc("GET "+base+"/security/tokens", h.adminTokensPage)
	mux.HandleFunc("POST "+base+"/security/tokens", h.createAdminToken)
	mux.HandleFunc("POST "+base+"/security/tokens/{token_id}/revoke", h.revokeAdminToken)
	mux.HandleFunc("GET "+base+"/security/reports", h.securityReportsPage)
	mux.HandleFunc("GET "+base+"/security/reports/{tracking_id}", h.securityReportDetailPage)
	mux.HandleFunc("POST "+base+"/security/reports/{tracking_id}", h.updateSecurityReport)
	mux.HandleFunc("GET "+base+"/security/policy", h.securityPolicyPage)
	mux.HandleFunc("POST "+base+"/security/policy", h.saveSecurityPolicy)
	mux.HandleFunc("GET "+base+"/security/thanks", h.securityThanksPage)
	mux.HandleFunc("POST "+base+"/security/thanks/{tracking_id}", h.updateSecurityThanks)
	mux.HandleFunc("GET "+base+"/security/keypair", h.securityKeypairPage)
	mux.HandleFunc("GET "+base+"/security/locked-accounts", h.lockedAccountsPage)
	mux.HandleFunc("POST "+base+"/security/locked-accounts/{kind}/{id}/unlock", h.unlockAccountPage)
	mux.HandleFunc("GET "+base+"/security/auth", h.securityAuthPage)
	mux.HandleFunc("POST "+base+"/security/auth", h.saveSecurityAuthPage)
	mux.HandleFunc("GET "+base+"/security/keypair/public", h.downloadSecurityPublicKey)
	mux.HandleFunc("POST "+base+"/security/keypair/generate", h.generateSecurityKeypair)
	mux.HandleFunc("POST "+base+"/security/keypair/rotate", h.rotateSecurityKeypair)
	mux.HandleFunc("POST "+base+"/security/keypair/republish", h.republishSecurityKeypair)
	mux.HandleFunc("POST "+base+"/security/keypair/private/export", h.exportSecurityPrivateKey)
	mux.HandleFunc("POST "+base+"/security/keypair/private/import", h.importSecurityPrivateKey)
	mux.HandleFunc("POST "+base+"/security/keypair/delete", h.deleteSecurityKeypair)
	mux.HandleFunc("GET "+base+"/agents", h.agentsPage)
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
	mux.HandleFunc("GET "+base+"/backup/download", h.downloadBackup)
	mux.HandleFunc("POST "+base+"/backup/create", h.createBackup)
	mux.HandleFunc("POST "+base+"/backup/test", h.testBackup)
	mux.HandleFunc("POST "+base+"/backup/delete", h.deleteBackup)
	mux.HandleFunc("POST "+base+"/backup/restore", h.restoreBackup)
	mux.HandleFunc("GET "+base+"/info", h.infoPage)
	mux.Handle(base, http.HandlerFunc(h.fallback))
	mux.Handle(base+"/", http.HandlerFunc(h.fallback))
	mux.HandleFunc("GET "+base, h.dashboard)
	mux.HandleFunc("GET "+base+"/", h.route)

	return h.withPrivacySignal(mux)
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
	if cookie, err := r.Cookie(middleware.DefaultCSRFCookie); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	return h.rotateCSRFCookie(w, r)
}

func (h *Handler) rotateCSRFCookie(w http.ResponseWriter, r *http.Request) string {
	token, err := security.RandomString(csrfTokenLength)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{
		Name:     middleware.DefaultCSRFCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: false,
		Secure:   h.cookieSecure(h.config.Server.CSRF.Secure, r),
		SameSite: http.SameSiteStrictMode,
	})
	return token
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
	prefs := Preferences{Theme: theme, FontSize: "medium", DateFormat: "YYYY-MM-DD", TimeFormat: "24h"}
	if current, ok := h.currentAdmin(r); ok {
		adminName = current.Username
		if stored, err := h.svc.Preferences(r.Context(), current.ID); err == nil {
			prefs = stored
		}
	}
	section := ""
	switch r.URL.Path {
	case h.config.AdminBasePath() + "/", h.config.AdminBasePath():
		section = "dashboard"
	case h.config.AdminBasePath() + "/settings":
		section = "settings"
	case h.config.AdminBasePath() + "/privacy":
		section = "privacy"
	case h.config.AdminBasePath() + "/network/blocklists":
		section = "blocklists"
	case h.config.AdminBasePath() + "/network/geoip":
		section = "geoip"
	case h.config.AdminBasePath() + "/tracking":
		section = "tracking"
	case h.config.AdminBasePath() + "/pages/help":
		section = "pages"
	case h.config.AdminBasePath() + "/pages":
		section = "pages"
	case h.config.AdminBasePath() + "/updates", h.config.AdminBasePath() + "/update":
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
	if strings.HasPrefix(r.URL.Path, h.config.AdminBasePath()+"/security/") {
		if section != "locked_accounts" {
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
		ToastDuration:        strconv.FormatFloat(h.config.Server.Notifications.WebUI.Duration.Duration().Seconds(), 'f', -1, 64),
		ToastWarningDuration: strconv.FormatFloat(h.config.Server.Notifications.WebUI.WarningDuration.Duration().Seconds(), 'f', -1, 64),
		ToastPosition:        h.config.Server.Notifications.WebUI.Position,
		ToastRuntimeURL:      "/static/css/runtime.css?v=" + version.AssetStamp() + "-" + h.config.ToastRuntimeStamp(),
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
	found, err := h.svc.CurrentAdmin(r.Context(), token)
	if err != nil {
		return Admin{}, false
	}
	return found, true
}

// setupData is the first-run setup page payload.
type setupData struct {
	Token    string
	Username string
	Reauth   bool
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
	data := setupData{Token: r.URL.Query().Get("token"), Username: "steward", Reauth: reauth}
	title := h.translate(w, r, "admin_panel.setup_title")
	if reauth {
		title = h.translate(w, r, "admin_panel.restore_reauth_title")
	}
	h.render(w, r, http.StatusOK, "adminsetup", title, data)
}

// setup creates the Primary Admin from the one-time setup token shown on
// the console at first run.
func (h *Handler) setup(w http.ResponseWriter, r *http.Request) {
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), setupData{Username: "steward"}, h.translate(w, r, "admin_panel.setup_form_error"))
		return
	}

	token := formValue(r, "token")
	if formValue(r, "restore_reauth") == "1" {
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
	username := formValue(r, "username")
	email := formValue(r, "email")
	password := r.PostFormValue("password")

	if _, err := h.svc.CompleteSetup(r.Context(), token, username, email, password); err != nil {
		status := http.StatusInternalServerError
		message := h.translate(w, r, "admin_panel.setup_account_error")
		switch {
		case errors.Is(err, ErrSetupComplete):
			if _, ok := h.currentAdmin(r); ok {
				redirect(w, r, h.config.AdminBasePath()+"/")
			} else if h.isRegularUser != nil && h.isRegularUser(r) {
				redirect(w, r, "/users")
			} else {
				redirect(w, r, "/server/auth/login")
			}
			return
		case errors.Is(err, ErrInvalidSetupToken):
			status = http.StatusUnauthorized
			message = h.translate(w, r, "admin_panel.setup_token_error")
		case errors.Is(err, user.ErrPasswordLength), errors.Is(err, user.ErrPasswordComposition), errors.Is(err, user.ErrPasswordWhitespace):
			status = http.StatusBadRequest
			message = "Password does not meet the configured policy"
		case errors.Is(err, ErrConflict):
			status = http.StatusConflict
		}
		h.renderErr(w, r, status, "adminsetup", h.translate(w, r, "admin_panel.setup_title"), setupData{Token: token, Username: username}, message)
		return
	}

	h.rotateCSRFCookie(w, r)
	redirect(w, r, "/server/auth/login")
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
	h.render(w, r, http.StatusOK, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), settingsData{
		ApplicationName: h.config.Server.ApplicationName,
		Tagline:         h.config.Server.ApplicationTagline,
	})
}

func (h *Handler) agentsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	agents, err := h.svc.ListAdminAgents(r.Context())
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	h.render(w, r, http.StatusOK, "adminagents", h.translate(w, r, "admin_agents.title"), agents)
}

func (h *Handler) agentDetailPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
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
	h.render(w, r, http.StatusOK, "adminagentdetail", agent.Name, struct {
		Agent   Agent
		Metrics []AgentMetricRecord
		Token   string
	}{Agent: agent, Metrics: metrics})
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
	h.render(w, r, http.StatusOK, "adminagentdetail", current.Name, struct {
		Agent             Agent
		Metrics           []AgentMetricRecord
		Token             string
		Command           string
		PowerShellCommand string
	}{Agent: current, Metrics: metrics, Token: created.Secret, Command: h.agentConnectionCommand(r, created.Secret), PowerShellCommand: h.agentPowerShellConnectionCommand(r, created.Secret)})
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
			ID:          token.ID,
			Name:        token.Name,
			Masked:      token.Masked(),
			Scope:       token.Scope,
			CreatedAt:   token.CreatedAt.Format(time.RFC3339),
			Revoked:     !token.RevokedAt.IsZero(),
			Expired:     !token.ExpiresAt.IsZero() && !now.Before(token.ExpiresAt),
			RotationDue: h.tokenRotationDue(token, now),
		}
		if !token.ExpiresAt.IsZero() {
			row.ExpiresAt = token.ExpiresAt.Format(time.RFC3339)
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

func (h *Handler) createAdminToken(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderAdminTokenError(w, r, admin.ID, http.StatusBadRequest, "tokens.create_error")
		return
	}
	name := formValue(r, "name")
	if name == "" {
		h.renderAdminTokenError(w, r, admin.ID, http.StatusBadRequest, "tokens.validation_error")
		return
	}
	scope, err := security.ParseScope(formValue(r, "scope"))
	if err != nil {
		h.renderAdminTokenError(w, r, admin.ID, http.StatusBadRequest, "tokens.validation_error")
		return
	}
	now := time.Now()
	expiresAt, err := adminTokenExpiration(formValue(r, "expiration"), formValue(r, "expires_at"), now, h.config.Server.Security.Tokens)
	if err != nil {
		h.renderAdminTokenError(w, r, admin.ID, http.StatusBadRequest, "tokens.validation_error")
		return
	}
	secret, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		slog.Error("admin token generation failed", "error", err)
		h.renderAdminTokenError(w, r, admin.ID, http.StatusInternalServerError, "tokens.create_error")
		return
	}
	token, err := serverstore.New(h.svc.store.db).CreateToken(r.Context(), model.Token{
		OwnerType: string(security.OwnerAdmin),
		OwnerID:   admin.ID,
		Name:      name,
		Hash:      security.HashToken(secret),
		Prefix:    security.TokenPrefixDisplay(secret),
		Last4:     security.TokenLast4(secret),
		Scope:     string(scope),
		ExpiresAt: expiresAt,
	})
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, serverstore.ErrConflict) {
			status = http.StatusConflict
		}
		slog.Error("admin token creation failed", "error", err)
		h.renderAdminTokenError(w, r, admin.ID, status, "tokens.create_error")
		return
	}
	h.recordAdminTokenEvent(r, admin, token, "token.created", map[string]any{
		"token_prefix": token.Prefix,
		"scope":        token.Scope,
		"expires_at":   token.ExpiresAt,
		"created_by":   admin.Username,
	})
	data, err := h.adminTokensData(r.Context(), admin.ID)
	if err != nil {
		slog.Error("admin token list after creation failed", "error", err)
		h.renderAdminTokenError(w, r, admin.ID, http.StatusInternalServerError, "tokens.load_error")
		return
	}
	data.CreatedToken = secret
	data.CreatedName = token.Name
	w.Header().Set("Cache-Control", "no-store")
	h.render(w, r, http.StatusCreated, "admintokens", h.translate(w, r, "tokens.title"), data)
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

// saveSettings applies the editable application identity fields and
// persists them to the resolved server.yml file.
func (h *Handler) saveSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), settingsData{
			ApplicationName: h.config.Server.ApplicationName,
			Tagline:         h.config.Server.ApplicationTagline,
		}, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	name := strings.TrimSpace(r.PostFormValue("application_name"))
	tagline := strings.TrimSpace(r.PostFormValue("application_tagline"))
	if name == "" || len([]rune(name)) > 120 || len([]rune(tagline)) > 240 {
		h.renderErr(w, r, http.StatusBadRequest, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), settingsData{
			ApplicationName: name,
			Tagline:         tagline,
		}, h.translate(w, r, "admin_panel.settings_validation_error"))
		return
	}
	oldName, oldTagline := h.config.Server.ApplicationName, h.config.Server.ApplicationTagline
	h.config.Server.ApplicationName = name
	h.config.Server.ApplicationTagline = tagline
	if err := h.config.Save(); err != nil {
		h.config.Server.ApplicationName = oldName
		h.config.Server.ApplicationTagline = oldTagline
		h.renderErr(w, r, http.StatusInternalServerError, "adminsettings", h.translate(w, r, "admin_panel.settings_title"), settingsData{
			ApplicationName: oldName,
			Tagline:         oldTagline,
		}, h.translate(w, r, "admin_panel.settings_save_error"))
		return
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
		return found, true
	}
	if h.isRegularUser != nil && h.isRegularUser(r) {
		redirect(w, r, "/users")
		return Admin{}, false
	}
	redirect(w, r, "/server/auth/login")
	return Admin{}, false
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
	ApplicationName string
	Tagline         string
}

type adminTokenRow struct {
	ID          int64
	Name        string
	Masked      string
	Scope       string
	CreatedAt   string
	ExpiresAt   string
	Revoked     bool
	Expired     bool
	RotationDue bool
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
