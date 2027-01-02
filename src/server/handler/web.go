package handler

import (
	_ "embed"
	"encoding/json"
	"errors"
	htmltemplate "html/template"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/markdown"
	"github.com/webappsgo/redxt/src/common/offline"
	"github.com/webappsgo/redxt/src/common/tracking"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/externalauth"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
)

const partialSessionCookieName = "partial_session"

//go:embed public.css
var publicCSS []byte

type webRoute struct {
	Method  string
	Path    string
	Class   string
	Handler http.HandlerFunc
}

func (h *Handler) projectZoneWebRoutes() []webRoute {
	return []webRoute{
		{Method: http.MethodGet, Path: "/", Handler: h.webIndex},
		{Method: http.MethodGet, Path: "/pxeboot", Handler: h.webPXEGuide},
		{Method: http.MethodGet, Path: "/pxeboot/{profile_id}/windows.ipxe", Handler: h.webPXEWindowsScript},
		{Method: http.MethodGet, Path: "/pxeboot/{profile_id}/{asset_path...}", Class: "download", Handler: h.webPXEAsset},
		{Method: http.MethodGet, Path: "/orgs/{slug}/boot-profiles", Handler: h.webOrgBootProfiles},
		{Method: http.MethodGet, Path: "/orgs/{slug}/boot-profiles/add", Handler: h.webOrgBootProfileAddPage},
		{Method: http.MethodPost, Path: "/orgs/{slug}/boot-profiles/add", Handler: h.webOrgBootProfileCreate},
		{Method: http.MethodGet, Path: "/orgs/{slug}/boot-profiles/{profile_id}", Handler: h.webOrgBootProfilePage},
		{Method: http.MethodPost, Path: "/orgs/{slug}/boot-profiles/{profile_id}", Handler: h.webOrgBootProfileSave},
		{Method: http.MethodGet, Path: "/orgs/{slug}/dhcp", Handler: h.webOrgDHCPScopeList},
		{Method: http.MethodGet, Path: "/orgs/{slug}/dhcp/scopes/add", Handler: h.webOrgDHCPScopeAddPage},
		{Method: http.MethodPost, Path: "/orgs/{slug}/dhcp/scopes/add", Handler: h.webOrgDHCPScopeAdd},
		{Method: http.MethodGet, Path: "/orgs/{slug}/dhcp/scopes/{scope_id}", Handler: h.webOrgDHCPScopePage},
		{Method: http.MethodPost, Path: "/orgs/{slug}/dhcp/scopes/{scope_id}", Handler: h.webOrgDHCPScopeSave},
		{Method: http.MethodGet, Path: "/orgs/{slug}/dhcp/leases", Handler: h.webOrgDHCPLeasesPage},
		{Method: http.MethodPost, Path: "/orgs/{slug}/dhcp/leases/{lease_id}/release", Handler: h.webOrgDHCPLeaseRelease},
		{Method: http.MethodGet, Path: "/users/agents", Handler: h.webUserAgentsPage},
		{Method: http.MethodGet, Path: "/users/domains", Handler: h.webUserDomains},
		{Method: http.MethodGet, Path: "/users/domains/add", Handler: h.webUserDomainAddPage},
		{Method: http.MethodPost, Path: "/users/domains/add", Handler: h.webUserDomainAdd},
		{Method: http.MethodGet, Path: "/users/domains/{domain}", Handler: h.webUserDomainPage},
		{Method: http.MethodGet, Path: "/users/domains/{domain}/dns", Handler: h.webUserDomainDNS},
		{Method: http.MethodGet, Path: "/users/domains/{domain}/ssl", Handler: h.webUserDomainSSL},
		{Method: http.MethodPost, Path: "/users/domains/{domain}/ssl", Handler: h.webUserDomainConfigureSSL},
		{Method: http.MethodPost, Path: "/users/domains/{domain}/ssl/renew", Handler: h.webUserDomainRenewSSL},
		{Method: http.MethodPost, Path: "/users/domains/{domain}/verify", Handler: h.webUserDomainVerify},
		{Method: http.MethodGet, Path: "/users/domains/{domain}/delete", Handler: h.webUserDomainDeletePage},
		{Method: http.MethodPost, Path: "/users/domains/{domain}/delete", Handler: h.webUserDomainDelete},
		{Method: http.MethodGet, Path: "/orgs/{slug}/domains", Handler: h.webOrgDomains},
		{Method: http.MethodGet, Path: "/orgs/{slug}/domains/add", Handler: h.webOrgDomainAddPage},
		{Method: http.MethodPost, Path: "/orgs/{slug}/domains/add", Handler: h.webOrgDomainAdd},
		{Method: http.MethodGet, Path: "/orgs/{slug}/domains/{domain}", Handler: h.webOrgDomainPage},
		{Method: http.MethodGet, Path: "/orgs/{slug}/domains/{domain}/dns", Handler: h.webOrgDomainDNS},
		{Method: http.MethodGet, Path: "/orgs/{slug}/domains/{domain}/ssl", Handler: h.webOrgDomainSSL},
		{Method: http.MethodPost, Path: "/orgs/{slug}/domains/{domain}/ssl", Handler: h.webOrgDomainConfigureSSL},
		{Method: http.MethodPost, Path: "/orgs/{slug}/domains/{domain}/ssl/renew", Handler: h.webOrgDomainRenewSSL},
		{Method: http.MethodPost, Path: "/orgs/{slug}/domains/{domain}/verify", Handler: h.webOrgDomainVerify},
		{Method: http.MethodPost, Path: "/orgs/{slug}/domains/{domain}/delete", Handler: h.webOrgDomainDelete},
		{Method: http.MethodGet, Path: "/orgs/{slug}/domains/{domain}/delete", Handler: h.webOrgDomainDeletePage},
		{Method: http.MethodPost, Path: "/orgs/{slug}/domains/{domain}", Handler: h.webSaveDomain},
		{Method: http.MethodPost, Path: "/users/agents", Handler: h.webCreateUserAgent},
		{Method: http.MethodGet, Path: "/users/agents/{agent_id}", Handler: h.webUserAgentPage},
		{Method: http.MethodPost, Path: "/users/agents/{agent_id}", Handler: h.webUpdateUserAgent},
		{Method: http.MethodPost, Path: "/users/agents/{agent_id}/token", Handler: h.webRotateUserAgentToken},
		{Method: http.MethodPost, Path: "/users/agents/{agent_id}/delete", Handler: h.webDeleteUserAgent},
		{Method: http.MethodGet, Path: "/orgs/{slug}/security/sessions", Handler: h.webOrgSessionsPage},
		{Method: http.MethodPost, Path: "/orgs/{slug}/security/sessions/{session_id}/revoke", Handler: h.webRevokeOrgSession},
		{Method: http.MethodGet, Path: "/orgs/{slug}/zones/{zone_id}/history", Handler: h.webZoneHistoryPage},
		{Method: http.MethodGet, Path: "/orgs/{slug}/zones/{zone_id}/history/{version_id}", Handler: h.webZoneVersionPage},
		{Method: http.MethodGet, Path: "/orgs/{slug}/zones/{zone_id}/dnssec/export", Class: "download", Handler: h.webExportZoneDS},
		{Method: http.MethodPost, Path: "/orgs/{slug}/zones", Handler: h.webCreateZone},
		{Method: http.MethodPost, Path: "/orgs/{slug}/zones/{zone_id}", Handler: h.webUpdateZone},
		{Method: http.MethodPost, Path: "/orgs/{slug}/zones/{zone_id}/delete", Handler: h.webDeleteZone},
		{Method: http.MethodPost, Path: "/orgs/{slug}/zones/{zone_id}/verification", Handler: h.webVerifyZone},
		{Method: http.MethodPost, Path: "/orgs/{slug}/zones/{zone_id}/records", Handler: h.webCreateZoneRecord},
		{Method: http.MethodPost, Path: "/orgs/{slug}/zones/{zone_id}/records/{record_id}", Handler: h.webUpdateZoneRecord},
		{Method: http.MethodPost, Path: "/orgs/{slug}/zones/{zone_id}/records/{record_id}/remove", Handler: h.webDeleteZoneRecord},
		{Method: http.MethodGet, Path: "/orgs/{slug}/zone-migrations/live-preview", Handler: h.webBINDLiveMigrationPage},
		{Method: http.MethodPost, Path: "/orgs/{slug}/zone-migrations/live-preview", Handler: h.webBINDLiveMigrationPreview},
		{Method: http.MethodPost, Path: "/orgs/{slug}/zone-migrations/apply", Handler: h.webBINDLiveMigrationApply},
		{Method: http.MethodGet, Path: "/orgs/{slug}/zones/{zone_id}", Handler: h.webZonePage},
		{Method: http.MethodPost, Path: "/orgs/{slug}/zones/{zone_id}/history/{version_id}/restore", Handler: h.webRestoreZoneVersion},
	}
}

// Web returns the server-rendered surface for PART 34, 35 and 36.
//
// Every page is a form that posts to a route on this same mux and is
// answered with a redirect, which is the plain HTML path PART 16
// requires to work before any script is considered.
func (h *Handler) Web() http.Handler {
	mux := h.routeRegistry.Fork(http.NewServeMux(), h.ExternalAuthProviderCondition, "page")
	mux.HandleFunc("GET /assets/app.css", h.webStylesheet)
	mux.HandleFunc("GET /server/tracking.js", h.webTrackingJS)
	mux.HandleFunc("POST /server/announcements/dismiss", h.webDismissAnnouncement)
	mux.HandleFunc("GET /server", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/server/about", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /server/about", h.webAbout)
	mux.HandleFunc("GET /server/terms", h.webTerms)
	mux.HandleFunc("GET /server/help", h.webHelp)
	for _, page := range h.enabledPageEntries("help") {
		metadata := redxtserver.PageMetadata{
			Path: page.Path, Hub: page.Hub, TitleKey: page.TitleKey,
			DescriptionKey: page.DescriptionKey, Order: page.Order, Sitemap: page.Sitemap,
			Enabled: func() bool { return page.Enabled == nil || page.Enabled(h) },
		}
		mux.Handle("GET "+page.Path, redxtserver.WithPageMetadata(metadata, page.Handler(h)))
	}
	mux.HandleFunc("GET /server/privacy", h.webPrivacy)
	mux.HandleFunc("GET /server/dpo", h.webDPO)
	mux.HandleFunc("POST /server/consent", h.webSaveConsent)
	mux.HandleFunc("POST /server/ccpa", h.webCCPA)
	mux.HandleFunc("GET /server/preferences", h.webPreferencesPage)
	mux.HandleFunc("POST /server/preferences", h.webSavePreferences)
	mux.HandleFunc("POST /server/preferences/sync", h.webPreferenceSyncPost)
	mux.HandleFunc("GET /server/preferences/sync/import", h.webPreferenceSyncImport)
	for _, page := range h.enabledPageEntries("preferences") {
		metadata := redxtserver.PageMetadata{
			Path: page.Path, Hub: page.Hub, TitleKey: page.TitleKey,
			DescriptionKey: page.DescriptionKey, Order: page.Order, Sitemap: page.Sitemap,
			Enabled: func() bool { return page.Enabled == nil || page.Enabled(h) },
		}
		mux.Handle("GET "+page.Path, redxtserver.WithPageMetadata(metadata, page.Handler(h)))
	}

	mux.HandleFunc("GET /server/auth/login", h.webLoginPage)
	mux.HandleFunc("POST /server/auth/login", h.webLogin)
	mux.HandleFunc("GET /server/auth/oidc/{provider}", h.oidcStart)
	mux.HandleFunc("GET /server/auth/oidc/{provider}/callback", h.oidcCallback)
	mux.HandleFunc("GET /server/auth/ldap", h.ldapChooser)
	mux.HandleFunc("GET /server/auth/ldap/{provider}", h.ldapLoginPage)
	mux.HandleFunc("POST /server/auth/ldap/{provider}", h.ldapBrowserLogin)
	mux.HandleFunc("GET /server/auth/saml", h.samlChooser)
	mux.HandleFunc("GET /server/auth/saml/{provider}", h.samlStart)
	mux.HandleFunc("POST /server/auth/saml/{provider}/acs", h.samlACS)
	mux.HandleFunc("GET /server/auth/saml/{provider}/metadata", h.samlMetadata)
	mux.HandleFunc("GET /server/auth/saml/{provider}/slo", h.samlLogoutStart)
	mux.HandleFunc("GET /server/auth/saml/{provider}/slo/callback", h.samlLogoutCallback)
	mux.HandleFunc("POST /server/auth/saml/{provider}/slo/callback", h.samlLogoutCallback)
	mux.HandleFunc("GET /server/auth/external/username", h.externalUsernamePage)
	mux.HandleFunc("POST /server/auth/external/username", h.externalUsernameSubmit)
	mux.HandleFunc("GET /server/auth/register", h.webRegisterPage)
	mux.HandleFunc("POST /server/auth/register", h.webRegister)
	mux.HandleFunc("GET /server/auth/invite/user/{code}", h.webInvitePage)
	mux.HandleFunc("GET /server/auth/activate/{token}", h.webUserActivation)
	mux.HandleFunc("POST /server/auth/activate/{token}", h.webUserActivation)
	mux.HandleFunc("POST /server/auth/logout", h.webLogout)
	mux.HandleFunc("GET /server/auth/2fa", h.webTwoFactorPage)
	mux.HandleFunc("POST /server/auth/2fa", h.webTwoFactor)
	mux.HandleFunc("GET /server/auth/passkey.js", h.webPasskeyLoginScript)
	mux.HandleFunc("GET /server/auth/primary-passkey.js", h.webPrimaryPasskeyLoginScript)
	mux.HandleFunc("POST /server/auth/passkey/challenge", h.webStartPartialPasskeyLogin)
	mux.HandleFunc("POST /server/auth/passkey/verify", h.webCompletePartialPasskeyLogin)
	mux.HandleFunc("POST /server/auth/passkey/primary/challenge", h.webStartPrimaryPasskeyLogin)
	mux.HandleFunc("POST /server/auth/passkey/primary/verify", h.webCompletePrimaryPasskeyLogin)
	mux.HandleFunc("POST /server/auth/recovery/use", h.webUseLoginRecovery)
	mux.HandleFunc("GET /server/auth/password/forgot", h.webForgotPage)
	mux.HandleFunc("POST /server/auth/password/forgot", h.webForgot)
	mux.HandleFunc("GET /server/auth/password/reset", h.webResetPage)
	mux.HandleFunc("POST /server/auth/password/reset", h.webReset)
	mux.HandleFunc("GET /server/auth/password/change-required", h.webRequiredPasswordPage)
	mux.HandleFunc("POST /server/auth/password/change-required", h.webRequiredPassword)
	mux.HandleFunc("GET /server/auth/verify/complete", h.webVerifyComplete)
	mux.HandleFunc("GET /server/auth/verify/{code}", h.webVerify)
	mux.HandleFunc("POST /server/auth/verify/{code}", h.webVerify)

	mux.HandleFunc("GET /users", h.webAccountPage)
	mux.HandleFunc("POST /users", h.webSaveAccount)
	mux.HandleFunc("GET /users/account", h.webAccountPage)
	mux.HandleFunc("POST /users/account", h.webSaveAccount)
	mux.HandleFunc("GET /uploads/avatars/{avatar}", h.serveAvatar)
	mux.Handle("POST /users/avatar", h.routeHandler("upload", http.HandlerFunc(h.webUploadAvatar)))
	mux.HandleFunc("POST /users/avatar/type", h.webSelectAvatar)
	mux.HandleFunc("GET /users/settings", h.webSettingsPage)
	mux.HandleFunc("POST /users/settings", h.webSaveSettings)
	mux.HandleFunc("GET /users/settings/notifications", h.webUserNotificationPreferences)
	mux.HandleFunc("POST /users/settings/notifications", h.webSaveUserNotificationPreferences)
	mux.HandleFunc("GET /users/security", h.webSecurityPage)
	mux.HandleFunc("GET /users/passkeys.js", h.webPasskeyScript)
	mux.HandleFunc("GET /users/tokens", h.webTokensPage)
	mux.HandleFunc("GET /users/notifications", h.webNotifications)
	if err := mux.Add(redxtserver.Route{
		Method: http.MethodGet, Kind: "internal", Internal: true,
		Path: "/users/notifications/ws", Class: "stream",
		Handler: h.routeHandler("stream", http.HandlerFunc(h.webNotificationsWS)),
	}); err != nil {
		panic(err)
	}
	mux.HandleFunc("GET /users/notifications/clear", h.webConfirmClearNotifications)
	mux.HandleFunc("POST /users/notifications/{notification_id}/read", h.webMarkNotificationRead)
	mux.HandleFunc("POST /users/notifications/read-all", h.webMarkAllNotificationsRead)
	mux.HandleFunc("POST /users/notifications/clear", h.webClearNotifications)
	mux.HandleFunc("GET /users/data/requests/{request_id}/status", h.webPrivacyStatus)
	mux.HandleFunc("POST /users/data/requests/{request_id}/status", h.webPrivacyStatusSubmit)
	mux.HandleFunc("POST /users/security/password", h.webChangePassword)
	mux.HandleFunc("POST /users/security/2fa/start", h.webTwoFactorStart)
	mux.HandleFunc("POST /users/security/2fa/verify", h.webTwoFactorConfirm)
	mux.HandleFunc("POST /users/security/recovery-keys/ack", h.webTwoFactorAcknowledge)
	mux.HandleFunc("POST /users/security/2fa/disable", h.webTwoFactorDisable)
	mux.HandleFunc("POST /users/security/recovery/regenerate", h.webRegenerateRecoveryKeys)
	mux.HandleFunc("POST /users/security/passkeys/registration/start", h.webStartPasskeyRegistration)
	mux.HandleFunc("POST /users/security/passkeys/registration/complete", h.webCompletePasskeyRegistration)
	mux.HandleFunc("POST /users/security/passkeys/{passkey_id}/revoke", h.webRevokePasskey)
	mux.HandleFunc("POST /users/security/sessions/{session_id}/revoke", h.webRevokeSession)
	mux.HandleFunc("POST /users/tokens", h.webIssueToken)
	mux.HandleFunc("POST /users/tokens/{token_id}/revoke", h.webRevokeToken)
	mux.HandleFunc("POST /users/tokens/{token_id}/rotate", h.webRotateToken)
	mux.HandleFunc("GET /users/{username}", h.webProfile)

	mux.HandleFunc("GET /orgs", h.webOrgsPage)
	mux.HandleFunc("POST /orgs", h.webCreateOrg)
	mux.HandleFunc("POST /users/invites/{code}", h.webAcceptInvite)
	mux.HandleFunc("GET /orgs/{slug}", h.webOrgPage)
	mux.HandleFunc("GET /orgs/{slug}/tokens", h.webOrgTokensPage)
	mux.HandleFunc("POST /orgs/{slug}/tokens", h.webCreateOrgToken)
	mux.HandleFunc("POST /orgs/{slug}/tokens/{token_id}/rotate", h.webRotateOrgToken)
	mux.HandleFunc("POST /orgs/{slug}/tokens/{token_id}/revoke", h.webRevokeOrgToken)
	for _, route := range h.projectZoneWebRoutes() {
		if route.Path == "/" {
			continue
		}
		mux.Handle(route.Method+" "+route.Path, h.routeHandler(route.Class, route.Handler))
	}
	mux.HandleFunc("POST /orgs/{slug}/settings", h.webSaveOrg)
	mux.HandleFunc("POST /orgs/{slug}/avatar", h.webUploadOrgAvatar)
	mux.HandleFunc("POST /orgs/{slug}/avatar/type", h.webSelectOrgAvatar)
	mux.HandleFunc("POST /orgs/{slug}/members/{member_id}", h.webSetMemberRole)
	mux.HandleFunc("POST /orgs/{slug}/members/{member_id}/remove", h.webRemoveMember)
	mux.HandleFunc("POST /orgs/{slug}/invites", h.webCreateInvite)
	mux.HandleFunc("POST /orgs/{slug}/invites/{invite_id}/revoke", h.webRevokeInvite)
	mux.HandleFunc("GET /orgs/{slug}/audit", h.webAudit)

	return h.withPrivacySignal(mux)
}

// Index renders the public landing page at / using the same server-side
// page shell and configured project content as the rest of the website.
func (h *Handler) Index() http.Handler {
	return http.HandlerFunc(h.webIndex)
}

func (h *Handler) webIndex(w http.ResponseWriter, r *http.Request) {
	if h.isPXEHost(r.Host) {
		h.webPXEGuide(w, r)
		return
	}
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "home", h.config.Server.ApplicationName, h.homePage(lang))
}

func (h *Handler) isPXEHost(requestedHost string) bool {
	if h == nil || h.publicURLs == nil {
		return false
	}
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h.publicURLs.StartupFQDN()), "."))
	base = strings.TrimPrefix(base, "www.")
	if !strings.Contains(requestedHost, "://") {
		requestedHost = "//" + requestedHost
	}
	return base != "" && strings.EqualFold(requestHost(requestedHost), "pxe."+base)
}

func (h *Handler) webPXEGuide(w http.ResponseWriter, r *http.Request) {
	guidePath := r.URL.Path == "/pxeboot" || (r.URL.Path == "/" && h.isPXEHost(r.Host))
	if !guidePath {
		http.NotFound(w, r)
		return
	}
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "pxe", h.config.Server.ApplicationName, pxeGuidePage{
		Title:      i18n.Translate(lang, "public.pxe.title"),
		Lead:       i18n.Translate(lang, "public.pxe.lead"),
		SetupTitle: i18n.Translate(lang, "public.pxe.setup_title"),
		Setup:      i18n.Translate(lang, "public.pxe.setup"),
		TFTPTitle:  i18n.Translate(lang, "public.pxe.tftp_title"),
		TFTP:       i18n.Translate(lang, "public.pxe.tftp"),
		HTTPTitle:  i18n.Translate(lang, "public.pxe.http_title"),
		HTTP:       i18n.Translate(lang, "public.pxe.http"),
		AdminTitle: i18n.Translate(lang, "public.pxe.admin_title"),
		Admin:      i18n.Translate(lang, "public.pxe.admin"),
	})
}

type pxeGuidePage struct {
	Title      string
	Lead       string
	SetupTitle string
	Setup      string
	TFTPTitle  string
	TFTP       string
	HTTPTitle  string
	HTTP       string
	AdminTitle string
	Admin      string
}

// WebPrefixes returns the patterns the main router mounts the
// server-rendered surface on.
func (h *Handler) WebPrefixes() []string {
	return []string{
		"/assets/",
		"/server",
		"/server/about",
		"/pxeboot",
		"/pxeboot/",
		"/server/terms",
		"/server/help",
		"/server/help/mcp",
		"/server/privacy",
		"/server/tracking.js",
		"/server/dpo",
		"/server/consent",
		"/server/ccpa",
		"/server/auth/",
		"/server/preferences",
		"/server/preferences/",
		"/users",
		"/users/",
		"/orgs",
		"/orgs/",
		"/uploads/avatars/",
		"/update",
		"/nic/update",
		"/update.php",
	}
}

// PublicSitemapPages returns anonymous frontend pages served by this
// handler. Authenticated account, organization and token pages are omitted.
func (h *Handler) PublicSitemapPages() []string {
	entries := h.routeRegistry.PageRegistry().Entries()
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Sitemap {
			paths = append(paths, entry.Path)
		}
	}
	return paths
}

type aboutPage struct {
	Tagline     string
	Description string
	Version     string
	Features    []string
	Links       []aboutLink
}

type aboutLink struct {
	Title string
	URL   string
}

type homeAction struct {
	ID    string
	Label string
	URL   string
}

type homeItem struct {
	ID          string
	Label       string
	Description string
	URL         string
}

type homeSection struct {
	ID          string
	Title       string
	Description string
	Items       []homeItem
}

type homePage struct {
	Title       string
	Description string
	Actions     []homeAction
	Sections    []homeSection
}

type helpPage struct {
	ID       string
	Title    string
	Text     string
	Example  string
	LinkText string
	LinkURL  string
	Address  string
}

type aboutResponse struct {
	Title   string `json:"title"`
	Content string `json:"content"`
	Format  string `json:"format"`
}

type termsResponse struct {
	Title   string `json:"title"`
	Content string `json:"content"`
	Format  string `json:"format"`
}

type helpPageLink struct {
	Title       string `json:"title"`
	Path        string `json:"path"`
	Description string `json:"-"`
}

type pageRegistryEntry struct {
	Hub            string
	Path           string
	TitleKey       string
	DescriptionKey string
	Order          int
	Sitemap        bool
	Enabled        func(*Handler) bool
	Handler        func(*Handler) http.HandlerFunc
}

func publicPageRegistry() []pageRegistryEntry {
	return []pageRegistryEntry{
		{Hub: "help", Path: "/server/help/mcp", TitleKey: "public.help.mcp_title", DescriptionKey: "public.help.mcp_description", Order: 1, Sitemap: true, Enabled: func(*Handler) bool { return true }, Handler: func(h *Handler) http.HandlerFunc { return h.webMCPHelp }},
		{Hub: "preferences", Path: "/server/preferences/tokens", TitleKey: "tokens.title", DescriptionKey: "tokens.lead", Order: 1, Enabled: func(h *Handler) bool { return h.config.Server.Users.Enabled && h.config.Server.Users.Tokens.Enabled }, Handler: func(h *Handler) http.HandlerFunc { return h.webTokensPage }},
		{Hub: "preferences", Path: "/server/preferences/sync", TitleKey: "public.pages.sync_title", DescriptionKey: "public.pages.sync_description", Order: 2, Sitemap: true, Enabled: func(*Handler) bool { return true }, Handler: func(h *Handler) http.HandlerFunc { return h.webPreferenceSyncPage }},
	}
}

func (h *Handler) enabledPageEntries(hub string) []pageRegistryEntry {
	entries := make([]pageRegistryEntry, 0)
	for _, entry := range publicPageRegistry() {
		if entry.Hub != hub || entry.Enabled == nil || !entry.Enabled(h) {
			continue
		}
		entries = append(entries, entry)
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Order < entries[j].Order })
	return entries
}

func (h *Handler) registeredPages(hub, lang string) []helpPageLink {
	entries := h.routeRegistry.PageRegistry().Child(hub).Entries()
	pages := make([]helpPageLink, 0, len(entries))
	for _, entry := range entries {
		if entry.TitleKey == "" {
			continue
		}
		pages = append(pages, helpPageLink{
			Title:       i18n.Translate(lang, entry.TitleKey),
			Path:        entry.Path,
			Description: i18n.Translate(lang, entry.DescriptionKey),
		})
	}
	return pages
}

type helpResponse struct {
	Title   string         `json:"title"`
	Content string         `json:"content"`
	Format  string         `json:"format"`
	Pages   []helpPageLink `json:"pages"`
}

type helpPageData struct {
	Sections   []helpPage
	MorePages  []helpPageLink
	CustomHTML htmltemplate.HTML
}

// webAbout renders the project description from the configured application
// identity and the product scope recorded in IDEA.md.
func (h *Handler) webAbout(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiAbout(w, r)
		return
	}
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "about", i18n.Translate(lang, "public.about.title"), h.aboutPage(lang))
}

func (h *Handler) webTerms(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiTerms(w, r)
		return
	}
	h.render(w, r, http.StatusOK, "terms", "Terms of Service", nil)
}

// webHelp renders help for the public endpoints that are implemented and
// registered by this server.
func (h *Handler) webHelp(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiHelp(w, r)
		return
	}
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "help", i18n.Translate(lang, "public.help.title"), helpPageData{
		Sections:   h.helpPage(lang),
		MorePages:  h.registeredPages("help", lang),
		CustomHTML: markdown.Render(h.config.Server.Pages.Help.Content, 2),
	})
}

// apiAbout returns the Markdown source used to describe this application.
func (h *Handler) apiAbout(w http.ResponseWriter, r *http.Request) {
	lang := h.requestLanguage(w, r)
	data := h.aboutPage(lang)
	format, content, ok := h.operatorSource(r, "about")
	if !ok {
		content = h.aboutMarkdown(lang, data)
		format = "markdown"
	} else {
		format = publicContentFormat(format)
	}
	sendOK(w, aboutResponse{
		Title:   h.config.Server.ApplicationName,
		Content: content,
		Format:  format,
	})
}

func (h *Handler) apiTerms(w http.ResponseWriter, r *http.Request) {
	format, content, ok := h.operatorSource(r, "terms")
	if !ok {
		content = defaultTermsMarkdown(h.config.Server.ApplicationName)
		format = "markdown"
	} else {
		format = publicContentFormat(format)
	}
	sendOK(w, termsResponse{Title: "Terms of Service", Content: content, Format: format})
}

func publicContentFormat(format string) string {
	switch format {
	case "md":
		return "markdown"
	case "txt":
		return "text"
	default:
		return format
	}
}

func defaultTermsMarkdown(appName string) string {
	return "## Acceptance\n\nUsing " + appName + " means accepting these terms. Stop using it if you do not agree.\n\n" +
		"## Account terms\n\nYou are responsible for the activity under your account and for keeping its credentials secret. Tell the operator about misuse of it.\n\n" +
		"## Acceptable use\n\nNo unlawful use, no abuse of other people, no attempt to bypass rate limits or access controls, and no testing beyond the security policy at `/server/security/policy`.\n\n" +
		"## Content\n\nYou keep the rights to what you submit and you give the operator the permission needed to store and show it as the service works. Do not submit what you have no right to share.\n\n" +
		"## Termination\n\nThe operator may suspend or end access that breaks these terms. You may stop using the service at any time.\n\n" +
		"## Liability\n\nThe service is provided as is, without warranty of any kind. To the extent the law allows, the operator is not liable for loss arising from its use.\n\n" +
		"## Changes\n\nThe terms may change. The current text on this page applies from the moment it is published.\n\n" +
		"## Governing law\n\nThe laws of the United States, without regard to conflict-of-law rules, apply unless the operator's own terms text names another jurisdiction."
}

// apiHelp returns the same help content as the HTML page, with the registered
// help pages in their display order.
func (h *Handler) apiHelp(w http.ResponseWriter, r *http.Request) {
	lang := h.requestLanguage(w, r)
	sendOK(w, helpResponse{
		Title:   i18n.Translate(lang, "public.help.title"),
		Content: h.helpMarkdown(lang, h.helpPage(lang)),
		Format:  "markdown",
		Pages:   h.registeredPages("help", lang),
	})
}

func (h *Handler) aboutPage(lang string) aboutPage {
	return aboutPage{
		Tagline:     h.config.Server.ApplicationTagline,
		Description: i18n.Translate(lang, "public.about.description"),
		Version:     version.Version(),
		Features: []string{
			i18n.Translate(lang, "public.about.feature_authoritative"),
			i18n.Translate(lang, "public.about.feature_recursive"),
			i18n.Translate(lang, "public.about.feature_security"),
			i18n.Translate(lang, "public.about.feature_ddns"),
			i18n.Translate(lang, "public.about.feature_redirects"),
			i18n.Translate(lang, "public.about.feature_data"),
		},
		Links: []aboutLink{
			{Title: i18n.Translate(lang, "public.about.github"), URL: "https://github.com/webappsgo/redxt"},
			{Title: i18n.Translate(lang, "public.about.official_site"), URL: officialSiteURL()},
		},
	}
}

func (h *Handler) homePage(lang string) homePage {
	return homePage{
		Title:       h.config.Server.ApplicationName,
		Description: i18n.Translate(lang, "public.home.description"),
		Actions: []homeAction{
			{ID: "login", Label: i18n.Translate(lang, "auth.login"), URL: "/server/auth/login"},
		},
		Sections: []homeSection{{
			ID:          "getting-started",
			Title:       i18n.Translate(lang, "public.help.getting_started"),
			Description: i18n.Translate(lang, "public.help.getting_started_text"),
			Items: []homeItem{
				{ID: "about", Label: i18n.Translate(lang, "public.about.title"), Description: i18n.Translate(lang, "public.home.about_description"), URL: "/server/about"},
				{ID: "help", Label: i18n.Translate(lang, "public.help.title"), Description: i18n.Translate(lang, "public.home.help_description"), URL: "/server/help"},
			},
		}},
	}
}

func (h *Handler) aboutMarkdown(lang string, data aboutPage) string {
	var b strings.Builder
	b.WriteString("# ")
	b.WriteString(h.config.Server.ApplicationName)
	b.WriteString("\n\n")
	b.WriteString(data.Tagline)
	b.WriteString("\n\n")
	b.WriteString(data.Description)
	b.WriteString("\n\n## ")
	b.WriteString(i18n.Translate(lang, "public.about.features"))
	b.WriteString("\n")
	for _, feature := range data.Features {
		b.WriteString("- ")
		b.WriteString(feature)
		b.WriteByte('\n')
	}
	b.WriteString("\n## ")
	b.WriteString(i18n.Translate(lang, "public.about.version"))
	b.WriteString("\n")
	b.WriteString(data.Version)
	b.WriteString("\n\n## ")
	b.WriteString(i18n.Translate(lang, "public.about.links"))
	b.WriteString("\n")
	for _, link := range data.Links {
		b.WriteString("- [")
		b.WriteString(link.Title)
		b.WriteString("](")
		b.WriteString(link.URL)
		b.WriteString(")\n")
	}
	b.WriteString("\n## ")
	b.WriteString(i18n.Translate(lang, "public.about.attribution"))
	b.WriteString("\n[IP Geolocation by DB-IP](https://db-ip.com/)\n")
	return b.String()
}

func (h *Handler) helpPage(lang string) []helpPage {
	pages := []helpPage{
		{
			ID:      "getting-started",
			Title:   i18n.Translate(lang, "public.help.getting_started"),
			Text:    i18n.Translate(lang, "public.help.getting_started_text"),
			Example: "curl -q -LSsf " + officialSiteURL() + "/server/healthz",
		},
		{
			ID:      "dns-query",
			Title:   i18n.Translate(lang, "public.help.dns_title"),
			Text:    i18n.Translate(lang, "public.help.dns_text"),
			Example: "dig @" + officialSiteHost() + " redxt.us SOA",
		},
		{
			ID:    "cli-health",
			Title: i18n.Translate(lang, "public.help.cli_title"),
			Text:  i18n.Translate(lang, "public.help.cli_text"),
		},
		{
			ID:    "troubleshooting",
			Title: i18n.Translate(lang, "public.help.troubleshooting"),
			Text:  i18n.Translate(lang, "public.help.troubleshooting_text"),
		},
	}
	if h.overlayAddresses != nil {
		onion, i2p := h.overlayAddresses()
		if onion != "" {
			pages = append(pages, helpPage{
				ID:      "tor-access",
				Title:   i18n.Translate(lang, "public.help.tor_title"),
				Text:    i18n.Translate(lang, "public.help.tor_text"),
				Address: onion,
			})
		}
		if i2p != "" {
			pages = append(pages, helpPage{
				ID:      "i2p-access",
				Title:   i18n.Translate(lang, "public.help.i2p_title"),
				Text:    i18n.Translate(lang, "public.help.i2p_text"),
				Address: i2p,
			})
		}
	}
	return pages
}

func officialSiteHost() string {
	return strings.TrimPrefix(strings.TrimPrefix(version.OfficialSite(), "https://"), "http://")
}

func officialSiteURL() string {
	host := officialSiteHost()
	if host == "" {
		return ""
	}
	return "https://" + host
}

func (h *Handler) helpMarkdown(lang string, pages []helpPage) string {
	var b strings.Builder
	b.WriteString("# ")
	b.WriteString(i18n.Translate(lang, "public.help.title"))
	b.WriteByte('\n')
	for _, page := range pages {
		b.WriteString("\n## ")
		b.WriteString(page.Title)
		b.WriteString("\n\n")
		b.WriteString(page.Text)
		b.WriteByte('\n')
		if page.Example != "" {
			b.WriteString("\n```sh\n")
			b.WriteString(page.Example)
			b.WriteString("\n```\n")
		}
		if page.LinkURL != "" {
			b.WriteString("\n[")
			b.WriteString(page.LinkText)
			b.WriteString("](")
			b.WriteString(page.LinkURL)
			b.WriteString(")\n")
		}
		if page.Address != "" {
			b.WriteString("\nhttp://")
			b.WriteString(page.Address)
			b.WriteByte('\n')
		}
	}
	if content := strings.TrimSpace(h.config.Server.Pages.Help.Content); content != "" {
		b.WriteString("\n")
		b.WriteString(content)
		b.WriteString("\n")
	}
	return b.String()
}

// csrfToken returns a valid signed double-submit token and renews its cookie on page reads.
func (h *Handler) csrfToken(w http.ResponseWriter, r *http.Request) string {
	secrets := middleware.CSRFSecrets(h.svc.ServerDB(), time.Now())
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
	return h.issueCSRFCookie(w, r, middleware.CSRFSecrets(h.svc.ServerDB(), time.Now()))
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
func (h *Handler) requestLanguage(w http.ResponseWriter, r *http.Request) string {
	cfg := h.config
	if !cfg.Server.I18n.Enabled {
		return cfg.Server.I18n.DefaultLanguage
	}
	if q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang"))); q != "" {
		if !i18n.IsSupported(q) {
			return i18n.DefaultLanguage
		}
		if h.config.Server.Privacy.Cookies.PreferencesEnabled && readPrivacyConsent(r).Preferences {
			http.SetCookie(w, &http.Cookie{Name: cfg.Server.I18n.CookieName, Value: q, Path: "/", MaxAge: int(cfg.Server.I18n.CookieMaxAge.Duration().Seconds()), Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode})
		}
		return q
	}
	return i18n.LangFromRequestCookie(r, cfg.Server.I18n.CookieName)
}

func (h *Handler) requestDisplayZone(w http.ResponseWriter, r *http.Request) *time.Location {
	if caller, ok := currentUser(r); ok {
		_, zone := h.userAgentDisplaySettings(w, r, caller.UserID)
		return zone
	}
	return h.serverDisplayZone(r)
}

// page builds the data every template receives.
func (h *Handler) page(w http.ResponseWriter, r *http.Request, title string, data any) template.Page {
	consent := readPrivacyConsent(r)
	if h.privacyOptOutSignal(r) {
		consent.Preferences = false
		consent.Analytics = false
	}
	consentMessage := h.config.Server.Privacy.Consent.Message
	if h.config.Server.Privacy.Data.Sold && h.config.Server.Privacy.Consent.MessageIfSold != "" {
		consentMessage = h.config.Server.Privacy.Consent.MessageIfSold
	}
	theme := h.config.Web.UI.Theme
	if theme == "" {
		theme = "dark"
	}
	if theme == "auto" {
		theme = ""
	}
	lang := h.requestLanguage(w, r)
	zone := h.requestDisplayZone(w, r)
	if cookie, err := r.Cookie("theme"); err == nil {
		switch cookie.Value {
		case "dark", "light":
			theme = cookie.Value
		case "auto":
			theme = ""
		}
	}
	p := template.Page{
		Title:                     title,
		Homepage:                  r.URL.Path == "/",
		FooterVersion:             version.Version(),
		FooterBuildDateTime:       "unknown",
		AppName:                   h.config.Server.ApplicationName,
		APIBase:                   h.apiBase(),
		Language:                  lang,
		Languages:                 i18n.Languages(),
		Theme:                     theme,
		NextTheme:                 nextTheme(theme),
		ToastDuration:             strconv.FormatFloat(h.config.Server.Notifications.WebUI.Duration.Duration().Seconds(), 'f', -1, 64),
		ToastWarningDuration:      strconv.FormatFloat(h.config.Server.Notifications.WebUI.WarningDuration.Duration().Seconds(), 'f', -1, 64),
		ToastPosition:             h.config.Server.Notifications.WebUI.Position,
		ToastRuntimeURL:           "/static/css/runtime.css?v=" + version.AssetStamp() + "-" + h.config.ToastRuntimeStamp(),
		CSRF:                      h.csrfToken(w, r),
		Announcements:             h.activeAnnouncements(r, time.Now().UTC()),
		Data:                      data,
		RequestPath:               r.URL.Path,
		OperatorContent:           map[string]htmltemplate.HTML{},
		OperatorContentPresent:    map[string]bool{},
		ConsentBanner:             h.config.Server.Privacy.Consent.ShowUntilAcknowledged && !consent.Essential && r.URL.Path != "/server/preferences",
		ShowConsentPreferences:    h.config.Server.Privacy.Consent.ShowPreferences,
		ConsentPreferencesEnabled: h.config.Server.Privacy.Cookies.PreferencesEnabled,
		ConsentAnalyticsEnabled:   h.config.Server.Privacy.Cookies.AnalyticsEnabled,
		ConsentPreferences:        consent.Preferences,
		ConsentAnalytics:          consent.Analytics,
		IsPreferencesPage:         r.URL.Path == "/server/preferences",
		ConsentMessage:            consentMessage,
		ConsentPolicyText:         h.config.Server.Privacy.Consent.PolicyText,
		ConsentAcceptText:         h.config.Server.Privacy.Consent.ButtonsAccept,
		ConsentDeclineText:        h.config.Server.Privacy.Consent.ButtonsDecline,
		ConsentPreferencesText:    h.config.Server.Privacy.Consent.PreferencesText,
		ConsentPolicyURL:          h.config.Server.Privacy.Consent.PolicyURL,
		GlobalPrivacyControl:      strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1",
		PrivacySignal:             h.privacySignal(r),
		ConsentRequired:           r.URL.Query().Get("consent_required") == "1",
	}
	if epoch := version.BuildEpoch(); epoch != 0 {
		p.FooterBuildDateTime = commonformat.FormatTimeInZone(time.Unix(epoch, 0), lang, zone)
	}
	if h.overlayAddresses != nil {
		onion, i2p := h.overlayAddresses()
		p.TorEnabled, p.TorRunning, p.TorExpose = onion != "", onion != "", h.config.Server.Tor.PublishAddress
		p.I2PEnabled, p.I2PRunning, p.I2PExpose = h.config.Server.I2P.Enabled, i2p != "", h.config.Server.I2P.PublishAddress
		if p.TorExpose {
			p.OnionAddress = onion
		}
		if p.I2PEnabled && p.I2PExpose {
			p.I2PAddress = i2p
		}
	}
	if offlinePagePath(r.URL.Path) && offlineRequestEligible(r, h.SessionCookieName(), admin.SessionCookieName(h.config)) && h.privacySignal(r) == "" {
		consent := readPrivacyConsent(r)
		ccpaCookie, err := r.Cookie("ccpa_opt_out")
		p.OfflineVariant = offline.Variant(theme, p.Language, consent.Essential, consent.Preferences, consent.Analytics, err == nil && ccpaCookie.Value == "true")
	}
	if h.trackingOverlayRequest(r) {
		p.ConsentPolicyURL = ""
	}
	if h.config.Server.Privacy.Cookies.AnalyticsEnabled && readPrivacyConsent(r).Analytics && h.privacySignal(r) == "" && !h.trackingOverlayRequest(r) {
		if snippet, enabled := tracking.Build(h.config.Server.Tracking); enabled {
			p.TrackingHead = snippet.Tags
			p.TrackingNoscript = tracking.Noscript(h.config.Server.Tracking)
		}
	}
	for _, name := range []string{"header", "about", "privacy", "footer", "terms"} {
		p.OperatorContent[name], p.OperatorContentPresent[name] = h.renderOperatorHTML(r, name)
	}
	p.LanguageName = i18n.NativeName(p.Language)
	if _, err := r.Cookie(h.config.Server.I18n.CookieName); err == nil {
		p.LanguageExplicit = true
	}
	if c, ok := currentUser(r); ok {
		if account, err := h.svc.User(r.Context(), c.UserID); err == nil {
			p.Viewer = &template.Viewer{
				ID:          account.ID,
				Username:    account.Username,
				DisplayName: account.DisplayName,
			}
		}
		if p.Viewer != nil && !c.Token && !c.Pending {
			items, itemsErr := h.svc.UserNotifications(r.Context(), c.UserID, false)
			count, countErr := h.svc.UserUnreadNotificationCount(r.Context(), c.UserID)
			if itemsErr == nil && countErr == nil {
				if len(items) > 5 {
					items = items[:5]
				}
				p.NotificationCenter = h.userNotificationCenter(p.Language, p.CSRF, items, count)
			}
		}
	}
	p.MultiUserEnabled = h.config.Server.Users.Enabled
	if p.MultiUserEnabled && h.svc != nil {
		p.RegistrationOpen = h.svc.RegistrationMode().SelfServiceAllowed()
	}
	if r.URL.Path != "/" {
		p.NavItems = append(p.NavItems, template.NavItem{Key: "nav.home", Path: "/", Current: false})
	}
	if p.Viewer == nil && p.MultiUserEnabled {
		p.NavItems = append(p.NavItems, template.NavItem{Key: "auth.login", Path: "/server/auth/login", Current: r.URL.Path == "/server/auth/login"})
		if p.RegistrationOpen {
			p.NavItems = append(p.NavItems, template.NavItem{Key: "public.pages.register", Path: "/server/auth/register", Current: r.URL.Path == "/server/auth/register"})
		}
	}
	if r.URL.Path == "/" && len(p.NavItems) > 0 {
		p.NavItems = append([]template.NavItem{{Key: "nav.home", Path: "/", Current: true}}, p.NavItems...)
	}
	p.ShowNavDrawer = len(p.NavItems) >= 2
	h.applyBranding(&p, r)
	if p.Viewer != nil {
		p.OfflineVariant = ""
	}
	return p
}

func (h *Handler) trackingOverlayRequest(r *http.Request) bool {
	host := requestHost(r.Host)
	if h.resolveOrigin != nil {
		_, origin := h.resolveOrigin(r)
		host = requestHost(origin)
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}

func (h *Handler) webTrackingJS(w http.ResponseWriter, r *http.Request) {
	snippet, enabled := tracking.Build(h.config.Server.Tracking)
	if !enabled || snippet.Body == "" || !h.config.Server.Privacy.Cookies.AnalyticsEnabled || !readPrivacyConsent(r).Analytics || h.privacySignal(r) != "" || h.trackingOverlayRequest(r) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(snippet.Body))
}

func (h *Handler) renderOperatorHTML(r *http.Request, name string) (htmltemplate.HTML, bool) {
	format, body, ok := h.operatorSource(r, name)
	if !ok {
		return "", false
	}
	rendered, err := markdown.RenderOperator(format, body, name == "header" || name == "footer")
	if err != nil {
		log.Printf("invalid branding.content.%s: %v; using built-in content", name, err)
		return "", false
	}
	return rendered, true
}

func (h *Handler) operatorSource(r *http.Request, name string) (string, string, bool) {
	entry, ok := h.config.Server.Branding.Content[name]
	if !ok {
		return "", "", false
	}
	format := entry.Format
	if format == "" {
		format = "md"
		if name == "header" || name == "footer" {
			format = "html"
		}
	}
	displayWriter := httptest.NewRecorder()
	lang := h.requestLanguage(displayWriter, r)
	body, ok := entry.Body.Resolve(lang)
	if !ok {
		return "", "", false
	}
	if len(body) > 256*1024 {
		log.Printf("invalid branding.content.%s: body exceeds 256 KiB; using built-in content", name)
		return "", "", false
	}
	zone := h.requestDisplayZone(displayWriter, r)
	buildDateTime := "unknown"
	if epoch := version.BuildEpoch(); epoch != 0 {
		buildDateTime = commonformat.FormatTimeInZone(time.Unix(epoch, 0), lang, zone)
	}
	values := map[string]string{
		"{current_year}": commonformat.YearInLanguage(time.Now().In(zone).Year(), lang),
		"{project_name}": paths.ProjectName(), "{project_org}": paths.ProjectOrg(), "{app_name}": h.config.Server.ApplicationName,
		"{project_version}": version.Version(), "{build_datetime}": buildDateTime,
		"{onion_address}": "", "{i2p_address}": "",
	}
	if h.overlayAddresses != nil {
		onion, i2p := h.overlayAddresses()
		if onion != "" && h.config.Server.Tor.PublishAddress {
			values["{onion_address}"] = onion
		}
		if i2p != "" && h.config.Server.I2P.PublishAddress {
			values["{i2p_address}"] = i2p
		}
	}
	for key, value := range values {
		body = strings.ReplaceAll(body, key, value)
	}
	if _, err := markdown.RenderOperator(format, body, name == "header" || name == "footer"); err != nil {
		log.Printf("invalid branding.content.%s: %v; using built-in content", name, err)
		return "", "", false
	}
	return format, body, true
}

func (h *Handler) webStylesheet(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(publicCSS)
}

func nextTheme(theme string) string {
	switch theme {
	case "dark":
		return "light"
	case "light":
		return "auto"
	default:
		return "dark"
	}
}

func (h *Handler) webPreferencesPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiGuestPreferences(w, r)
		return
	}
	lang := h.requestLanguage(w, r)
	consent := readPrivacyConsent(r)
	data := privacyPageData{
		Privacy:            h.config.Server.Privacy,
		MorePages:          h.registeredPages("preferences", lang),
		ConsentPreferences: h.config.Server.Privacy.Cookies.PreferencesEnabled && consent.Preferences,
		ConsentAnalytics:   h.config.Server.Privacy.Cookies.AnalyticsEnabled && consent.Analytics,
		CCPAOptedOut:       privacyOptedOut(r),
		GPCReceived:        strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1",
		PrivacySignal:      h.privacySignal(r),
		ConsentRequired:    r.URL.Query().Get("consent_required") == "1",
	}
	h.render(w, r, http.StatusOK, "preferences", i18n.Translate(lang, "public.pages.preferences"), data)
}

func (h *Handler) webSavePreferences(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if err := parseForm(r); err != nil {
		http.Redirect(w, r, "/server/preferences", http.StatusSeeOther)
		return
	}
	if formValue(r, "action") == "reset" {
		secure := h.requestHTTPS(r)
		for _, name := range []string{"theme", h.config.Server.I18n.CookieName, "cookie_consent", "ccpa_opt_out", "redxt_build", dismissedAnnouncementsCookie} {
			if name == "" {
				continue
			}
			http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: secure, SameSite: http.SameSiteLaxMode})
		}
		http.SetCookie(w, &http.Cookie{
			Name: "admin_theme", Value: "", Path: h.config.AdminBasePath(), MaxAge: -1,
			HttpOnly: true, Secure: h.cookieSecure(h.config.Server.Session.Secure, r),
			SameSite: http.SameSiteLaxMode,
		})
		for _, cookie := range r.Cookies() {
			if strings.HasPrefix(cookie.Name, "redxt_pref_") {
				http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: "/", MaxAge: -1, Secure: secure, SameSite: http.SameSiteLaxMode})
			}
		}
		w.Header().Set("Clear-Site-Data", `"storage"`)
		http.Redirect(w, r, "/server/preferences", http.StatusSeeOther)
		return
	}
	state := readPrivacyConsent(r)
	if formValue(r, "consent_form") == "1" {
		state.Essential = true
		if h.config.Server.Privacy.Cookies.PreferencesEnabled {
			state.Preferences = formValue(r, "consent_preferences") == "on"
		}
		if h.config.Server.Privacy.Cookies.AnalyticsEnabled {
			state.Analytics = formValue(r, "consent_analytics") == "on"
		}
		state.Timestamp = time.Now().Unix()
		if h.privacyOptOutSignal(r) {
			if h.config.Server.Privacy.Cookies.PreferencesEnabled {
				state.Preferences = false
			}
			if h.config.Server.Privacy.Cookies.AnalyticsEnabled {
				state.Analytics = false
			}
		}
		_ = h.recordPrivacyAudit(r, "compliance.consent_updated", map[string]any{
			"consent_type": "cookies", "essential": true,
			"preferences": state.Preferences, "analytics": state.Analytics,
			"policy_version": h.config.Server.Privacy.Consent.PolicyVersion,
		})
		encoded, err := json.Marshal(state)
		if err == nil {
			http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/", MaxAge: privacyCookieMaxAge, Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode})
		}
		if h.config.Server.Privacy.Data.Sold {
			ccpaOptOut := formValue(r, "ccpa_opt_out") == "on" || strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1"
			if ccpaOptOut {
				http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: privacyCookieMaxAge, Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode})
			} else {
				http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "", Path: "/", MaxAge: -1, Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode})
			}
			choice := formValue(r, "ccpa_opt_out")
			if strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1" {
				choice = "opt-out"
			}
			_ = h.recordPrivacyAudit(r, "compliance.ccpa_opt_out", map[string]any{"choice": choice})
		}
	}
	consentRequired := false
	if strings.TrimSpace(formValue(r, "theme")) != "" || strings.TrimSpace(formValue(r, "lang")) != "" {
		consentRequired = !h.config.Server.Privacy.Cookies.PreferencesEnabled || !state.Preferences
	}
	if !h.privacyOptOutSignal(r) && h.config.Server.Privacy.Cookies.PreferencesEnabled && state.Preferences {
		lang := strings.TrimSpace(formValue(r, "lang"))
		if lang != "" && lang != "auto" && i18n.IsSupported(lang) {
			http.SetCookie(w, &http.Cookie{Name: h.config.Server.I18n.CookieName, Value: strings.ToLower(lang), Path: "/", MaxAge: int(h.config.Server.I18n.CookieMaxAge.Duration().Seconds()), Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode})
		} else if lang == "auto" {
			http.SetCookie(w, &http.Cookie{Name: h.config.Server.I18n.CookieName, Value: "", Path: "/", MaxAge: -1, Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode})
		}
		if theme := strings.TrimSpace(formValue(r, "theme")); theme == "dark" || theme == "light" || theme == "auto" {
			value := theme
			if theme == "auto" {
				value = "auto"
			}
			http.SetCookie(w, &http.Cookie{Name: "theme", Value: value, Path: "/", MaxAge: 365 * 24 * 60 * 60, Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode})
		}
	}
	target := "/server/preferences"
	if redirectTo := strings.TrimSpace(formValue(r, "redirect")); strings.HasPrefix(redirectTo, "/") && !strings.HasPrefix(redirectTo, "//") && !strings.HasPrefix(redirectTo, "/\\") && !strings.ContainsAny(redirectTo, "\r\n") {
		target = redirectTo
	}
	if consentRequired {
		fragment := ""
		if index := strings.IndexByte(target, '#'); index >= 0 {
			fragment, target = target[index:], target[:index]
		}
		separator := "?"
		if strings.Contains(target, "?") {
			separator = "&"
		}
		target += separator + url.Values{"consent_required": {"1"}}.Encode() + fragment
	}
	redirect(w, r, target)
}

// render writes a page, or a plain error when the template surface is
// switched off.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, status int, name, title string, data any) {
	w.Header().Set("Cache-Control", "no-store")
	if h.templates == nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	if wantsFrontendJSON(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = apierror.WriteJSON(w, apierror.Response{OK: true, Data: data})
		return
	}
	page := h.page(w, r, title, data)
	buffer := httptest.NewRecorder()
	if err := h.templates.Render(buffer, status, name, page); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if httputil.NegotiateFrontend(r) == httputil.FormatText {
		text := httputil.HTML2TextConverter(buffer.Body.String(), 80)
		w.Header().Set("Content-Type", httputil.FormatText.ContentType())
		w.WriteHeader(status)
		_, _ = w.Write([]byte(text))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if status == http.StatusOK && r.Method == http.MethodGet && page.OfflineVariant != "" {
		w.Header().Set("X-Offline-Cache", "public")
		w.Header().Set("X-Offline-Variant", page.OfflineVariant)
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Accept-Language")
	}
	w.WriteHeader(status)
	_, _ = w.Write(buffer.Body.Bytes())
}

// RenderCSRFFailure renders the negotiated frontend response for a rejected form.
func (h *Handler) RenderCSRFFailure(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	format := httputil.NegotiateFrontend(r)
	if format == httputil.FormatJSON {
		_ = apierror.SendErrorCode(w, apierror.CodeCSRFFailed)
		return
	}
	if format == httputil.FormatText {
		w.Header().Set("Content-Type", httputil.FormatText.ContentType())
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(i18n.Translate(h.requestLanguage(w, r), "common.csrf_failed") + "\n"))
		return
	}
	page := h.page(w, r, i18n.Translate(h.requestLanguage(w, r), "common.error"), struct {
		ReturnPath string
	}{ReturnPath: r.URL.Path})
	page.Error = i18n.Translate(page.Language, "common.csrf_failed")
	buffer := httptest.NewRecorder()
	if h.templates != nil && h.templates.Render(buffer, http.StatusForbidden, "error", page) == nil {
		w.Header().Set("Content-Type", httputil.FormatHTML.ContentType())
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(buffer.Body.Bytes())
		return
	}
	w.Header().Set("Content-Type", httputil.FormatHTML.ContentType())
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>403 Forbidden</title><main><h1>403 Forbidden</h1><p>CSRF token validation failed</p><p>Reload the page and submit again.</p><a href=\"/\">Home</a></main></html>"))
}

func offlinePagePath(path string) bool {
	switch path {
	case "/", "/server/about", "/server/terms", "/server/help":
		return true
	default:
		return false
	}
}

func offlineRequestEligible(r *http.Request, userSession, adminSession string) bool {
	if r == nil || r.Method != http.MethodGet || strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return false
	}
	for _, name := range []string{userSession, adminSession, partialSessionCookieName} {
		if name == "" {
			continue
		}
		if _, err := r.Cookie(name); err == nil {
			return false
		}
	}
	return true
}

func wantsFrontendJSON(r *http.Request) bool {
	return httputil.IsOurCLIClient(r) || httputil.AcceptsJSON(r)
}

// renderErr writes a page with a failure message attached.
func (h *Handler) renderErr(w http.ResponseWriter, r *http.Request, name, title string, data any, err error) {
	if h.templates == nil {
		sendErr(w, err)
		return
	}
	e := translate(err)
	setAccountLockRetryAfter(w, err)
	var locked *service.AccountLockedError
	if errors.As(err, &locked) {
		lang := h.requestLanguage(w, r)
		if locked.Permanent {
			e.Message = i18n.Translate(lang, "auth.locked_permanent")
		} else {
			minutes := int64((locked.RetryAfter + time.Minute - 1) / time.Minute)
			if minutes < 1 {
				minutes = 1
			}
			e.Message = i18n.TranslateFormat(lang, "auth.locked_temporary", map[string]string{"minutes": commonformat.CountInLanguage(minutes, lang)})
		}
	}
	if wantsFrontendJSON(r) {
		_ = apierror.SendError(w, e)
		return
	}
	if httputil.NegotiateFrontend(r) == httputil.FormatText {
		w.Header().Set("Content-Type", httputil.FormatText.ContentType())
		w.WriteHeader(e.HTTPStatusCode)
		_, _ = w.Write([]byte("ERROR: " + e.Code + ": " + e.Message + "\n"))
		return
	}
	p := h.page(w, r, title, data)
	p.Error = e.Message
	if renderErr := h.templates.Render(w, e.HTTPStatusCode, name, p); renderErr != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

// redirect answers a successful form submission.
//
// A POST is always answered with a redirect so that reloading the
// resulting page does not resubmit the form.
func redirect(w http.ResponseWriter, r *http.Request, target string) {
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// webUser resolves the signed-in account or sends the visitor to the
// sign-in page.
func (h *Handler) webUser(w http.ResponseWriter, r *http.Request) (caller, bool) {
	c, ok := currentUser(r)
	if !ok || c.Token {
		redirect(w, r, "/server/auth/login")
		return caller{}, false
	}
	if c.Pending {
		redirect(w, r, "/server/auth/2fa")
		return caller{}, false
	}
	if !h.passwordChangeAccess(w, r, c.UserID, true) {
		return caller{}, false
	}
	return c, true
}

// webOrg resolves the organization named in the path.
func (h *Handler) webOrg(w http.ResponseWriter, r *http.Request) (caller, service.OrgAccess, bool) {
	c, ok := h.webUser(w, r)
	if !ok {
		return caller{}, service.OrgAccess{}, false
	}
	access, err := h.svc.AccessBySlug(r.Context(), r.PathValue("slug"), c.UserID)
	if err != nil {
		h.render(w, r, http.StatusNotFound, "message", "Not found", messageData{
			Body:     "That organization does not exist, or you are not a member of it.",
			LinkURL:  "/orgs",
			LinkText: "Your organizations",
		})
		return caller{}, service.OrgAccess{}, false
	}
	return c, access, true
}

// messageData is the payload of the generic result page.
type messageData struct {
	Body     string
	LinkURL  string
	LinkText string
}

type verificationData struct {
	Token string
}

// secretData is the payload of the one-time secret page.
type secretData struct {
	Secret            string
	Extra             []string
	AcknowledgementID string
	ExtraTitle        string
	ConfirmURL        string
	AcknowledgeURL    string
	LinkURL           string
	LinkText          string
}

// loginData is the sign-in page payload.
type loginData struct {
	RegistrationOpen  bool
	ExternalProviders []externalLoginProviderLink
	ChooserProviders  []externalLoginProviderLink
	LDAPProvider      string
	LDAPDisplayName   string
}

// registerData is the registration page payload.
type registerData struct {
	Closed         bool
	InviteRequired bool
	Code           string
}

// resetData is the password-reset page payload.
type resetData struct {
	Token string
}

// accountData is the profile page payload.
type accountData struct {
	User userView
}

// securityData is the security page payload.
type securityData struct {
	Email            string
	EmailVerified    bool
	TwoFactorEnabled bool
	Passkeys         []securityPasskeyPageRow
	Sessions         []securitySessionPageRow
	Tokens           []tokenView
	Orgs             []orgView
}

type securityPasskeyPageRow struct {
	service.PasskeyInfo
	CreatedAtView  tokenPageTimeView
	LastUsedAtView tokenPageTimeView
}

type securitySessionPageRow struct {
	model.Session
	LastActiveView tokenPageTimeView
}

type tokenPageData struct {
	Tokens        []tokenPageRow
	Orgs          []orgView
	IsPreferences bool
	CreatedSecret string
}

type tokenPageTimeView struct {
	Display string
	RFC3339 string
}

type tokenPageRow struct {
	tokenView
	CreatedAtView  tokenPageTimeView
	LastUsedAtView tokenPageTimeView
	ExpiresAtView  tokenPageTimeView
	HasExpiresAt   bool
}

// orgsData is the organization index payload.
type orgsData struct {
	Orgs           []orgView
	CanCreate      bool
	InviteRequired bool
}

// orgData is the organization detail payload.
type orgData struct {
	Org              orgView
	Role             string
	SessionsOnly     bool
	TokensOnly       bool
	Sessions         []orgSessionPageRow
	CanManageMembers bool
	CanManageTokens  bool
	CanManageZones   bool
	CanSettings      bool
	Members          []orgMemberPageRow
	Invites          []orgInvitePageRow
	Tokens           []tokenView
	Domains          []domainView
	Zones            []model.Zone
	ZoneTemplates    []model.ZoneTemplate
}

type orgSessionPageRow struct {
	Session      store.OrgSession
	CreatedAt    tokenPageTimeView
	LastActiveAt tokenPageTimeView
}

type orgMemberPageRow struct {
	Member   memberView
	JoinedAt tokenPageTimeView
}

type orgInvitePageRow struct {
	Invite    inviteView
	ExpiresAt tokenPageTimeView
}

// webOrgSessionsPage shows active sessions for organization owners and admins.
func (h *Handler) webOrgSessionsPage(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	sessions, _, err := h.svc.ListOrgSessions(r.Context(), access.Org.ID, c.UserID, 100, 0)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	lang, displayZone := h.userAgentDisplaySettings(w, r, c.UserID)
	prefs, err := h.svc.Preferences(r.Context(), c.UserID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	rows := make([]orgSessionPageRow, 0, len(sessions))
	for _, session := range sessions {
		rows = append(rows, orgSessionPageRow{
			Session:      session,
			CreatedAt:    userDateTimeView(session.CreatedAt, lang, displayZone, prefs.DateFormat, prefs.TimeFormat),
			LastActiveAt: userDateTimeView(session.LastSeenAt, lang, displayZone, prefs.DateFormat, prefs.TimeFormat),
		})
	}
	h.render(w, r, http.StatusOK, "org", access.Org.Name+" sessions", orgData{
		Org:          newOrgView(access.Org),
		Role:         string(access.Role),
		SessionsOnly: true,
		Sessions:     rows,
	})
}

// webRevokeOrgSession ends an organization member session after the shared
// CSRF middleware validates the form token.
func (h *Handler) webRevokeOrgSession(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	if err := h.svc.RevokeOrgSession(r.Context(), access.Org.ID, c.UserID, r.PathValue("session_id")); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/security/sessions")
}

type zonePageData struct {
	Slug         string
	Zone         model.Zone
	DSRecords    []string
	Primaries    string
	AlsoNotify   string
	Records      []model.Record
	Verification service.VerificationRecord
	CanEdit      bool
	CanAdmin     bool
}

// auditData is the audit page payload.
type auditData struct {
	Slug    string
	Entries []auditPageRow
}

type auditPageRow struct {
	Entry     model.AuditEntry
	CreatedAt tokenPageTimeView
}

// webLoginPage renders the sign-in form.
func (h *Handler) webLoginPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiLoginForm(w, r)
		return
	}
	mode := h.svc.RegistrationMode()
	h.render(w, r, http.StatusOK, "login", "Sign in", loginData{
		RegistrationOpen:  mode.SelfServiceAllowed() || mode.InviteAllowed(),
		ExternalProviders: h.externalLoginProviders(),
	})
}

// webLogin verifies a password and opens a session.
//
// The form is shared between Regular Users and the Server Admin per
// PART 17's isolation rule: the page carries no hint an admin panel
// exists, so a failed Regular User login is retried against the admin
// account space before either is reported as a failure.
func (h *Handler) webLogin(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiLogin(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "login", "Sign in", loginData{}, err)
		return
	}

	identifier := formValue(r, "identifier")
	password := r.PostFormValue("password")

	result, err := h.svc.Login(r.Context(), service.LoginInput{
		Identifier: identifier,
		Password:   password,
		IP:         h.clientIP(r),
		UserAgent:  r.UserAgent(),
	})
	if err == nil {
		middleware.MarkLoginAttempt(r, middleware.LoginAttemptSucceeded)
		if result.TwoFactorPending {
			h.setPartialSession(w, r, result.PartialToken)
			h.rotateCSRFCookie(w, r)
			redirect(w, r, "/server/auth/2fa")
			return
		}
		h.setSession(w, r, result.SessionToken)
		h.rotateCSRFCookie(w, r)
		if result.User.MustChangePassword {
			redirect(w, r, "/server/auth/password/change-required")
			return
		}
		redirect(w, r, "/users")
		return
	}

	if h.admin != nil {
		token, account, adminErr := h.admin.Login(r.Context(), identifier, password, h.clientIP(r), r.UserAgent())
		if adminErr == nil {
			middleware.MarkLoginAttempt(r, middleware.LoginAttemptSucceeded)
			if partial, pendingErr := h.svc.PendingLoginChallenge(r.Context(), token); pendingErr == nil && partial.AccountType == "admin" {
				h.setPartialSession(w, r, token)
				h.rotateCSRFCookie(w, r)
				redirect(w, r, "/server/auth/2fa")
				return
			}
			admin.SetSessionCookie(w, r, h.config, token, h.isHTTPS)
			h.rotateCSRFCookie(w, r)
			if account.MustChangePassword {
				redirect(w, r, "/server/auth/password/change-required")
				return
			}
			redirect(w, r, h.config.AdminBasePath()+"/")
			return
		}
		if errors.Is(adminErr, admin.ErrAccountLocked) {
			var locked *admin.AccountLockedError
			if errors.As(adminErr, &locked) {
				err = &service.AccountLockedError{RetryAfter: locked.RetryAfter, Permanent: locked.Permanent}
			} else {
				err = service.ErrAccountLocked
			}
		}
	}
	if errors.Is(err, service.ErrInvalidCredentials) {
		middleware.MarkLoginAttempt(r, middleware.LoginAttemptFailed)
	}

	mode := h.svc.RegistrationMode()
	h.renderErr(w, r, "login", "Sign in", loginData{
		RegistrationOpen: mode.SelfServiceAllowed() || mode.InviteAllowed(),
	}, err)
}

// registerPageData describes the registration form for the current mode.
func (h *Handler) registerPageData(code string) registerData {
	mode := h.svc.RegistrationMode()
	return registerData{
		Closed:         !mode.SelfServiceAllowed() && !mode.InviteAllowed(),
		InviteRequired: !mode.SelfServiceAllowed() && mode.InviteAllowed(),
		Code:           code,
	}
}

// webRegisterPage renders the registration form.
func (h *Handler) webRegisterPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiRegisterForm(w, r)
		return
	}
	h.render(w, r, http.StatusOK, "register", "Create an account", h.registerPageData(""))
}

// webInvitePage renders the registration form with an invite filled in.
func (h *Handler) webInvitePage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiRegisterForm(w, r)
		return
	}
	h.render(w, r, http.StatusOK, "register", "Create an account",
		h.registerPageData(r.PathValue("code")))
}

// webRegister creates an account.
func (h *Handler) webRegister(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiRegister(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "register", "Create an account", h.registerPageData(""), err)
		return
	}

	code := formValue(r, "invite")
	_, err := h.svc.Register(r.Context(), service.RegisterInput{
		Username:   formValue(r, "username"),
		Email:      formValue(r, "email"),
		Password:   r.PostFormValue("password"),
		InviteCode: code,
	})
	if err != nil {
		h.renderErr(w, r, "register", "Create an account", h.registerPageData(code), err)
		return
	}
	redirect(w, r, "/server/auth/login")
}

// webLogout ends the session and returns to the sign-in page.
func (h *Handler) webLogout(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiLogout(w, r)
		return
	}
	providerName, logoutURL := h.oidcLogoutURL(r, h.oidcSessionSource(r))
	samlProviderName, samlLogoutURL := h.samlLogoutURL(r, h.oidcSessionSource(r))
	if token := h.sessionToken(r); token != "" {
		_ = h.svc.Logout(r.Context(), token)
	}
	if h.admin != nil {
		if cookie, err := r.Cookie(admin.SessionCookieName(h.config)); err == nil && cookie.Value != "" {
			_ = h.admin.Logout(r.Context(), cookie.Value)
			admin.ClearSessionCookie(w, r, h.config, h.isHTTPS)
		}
	}
	h.clearSession(w, r)
	h.rotateCSRFCookie(w, r)
	if providerName != "" {
		h.auditOIDCLogout(r, providerName, logoutURL != "")
	}
	if logoutURL != "" {
		redirect(w, r, logoutURL)
		return
	}
	if samlProviderName != "" && h.securityEvent != nil {
		_ = h.securityEvent(r.Context(), "saml.logout", map[string]any{"provider": samlProviderName, "idp_logout": samlLogoutURL != ""})
	}
	if samlLogoutURL != "" {
		redirect(w, r, samlLogoutURL)
		return
	}
	redirect(w, r, "/server/auth/login")
}

func (h *Handler) oidcSessionSource(r *http.Request) string {
	if h.admin != nil {
		if cookie, err := r.Cookie(admin.SessionCookieName(h.config)); err == nil && cookie.Value != "" {
			if db := h.admin.ServerDB(); db != nil {
				var source string
				if db.QueryRowContext(r.Context(), `SELECT source FROM admin_sessions WHERE session_hash = ?`, security.HashToken(cookie.Value)).Scan(&source) == nil {
					return source
				}
			}
		}
	}
	if h.svc != nil {
		if token := h.sessionToken(r); token != "" {
			if session, err := h.svc.Store().SessionByHash(r.Context(), security.HashToken(token)); err == nil {
				return session.Source
			}
		}
	}
	return ""
}

func (h *Handler) oidcLogoutURL(r *http.Request, source string) (string, string) {
	if !strings.HasPrefix(source, "oidc:") {
		return "", ""
	}
	providerName := strings.TrimPrefix(source, "oidc:")
	provider, enabled := h.oidcProvider(providerName)
	if !enabled {
		return providerName, ""
	}
	if enabled, configured := provider["rp_initiated_logout"].(bool); configured && !enabled {
		return providerName, ""
	}
	if h.publicURLs == nil {
		return providerName, ""
	}
	postLogoutURL := ""
	if h.resolveOrigin != nil {
		_, origin := h.resolveOrigin(r)
		if parsed, err := url.Parse(strings.TrimSpace(origin)); err == nil && parsed.IsAbs() && parsed.Host != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == "" {
			parsed.Path = "/server/auth/login"
			parsed.RawPath = ""
			postLogoutURL = parsed.String()
		}
	}
	if postLogoutURL == "" {
		postLogoutURL = h.publicURLs.BuildURL(r, "/server/auth/login")
	}
	if postLogoutURL == "" {
		return providerName, ""
	}
	client, err := externalauth.NewOIDCClient(r.Context(), provider, "")
	if err != nil {
		return providerName, ""
	}
	logoutURL, ok := client.EndSessionURL(postLogoutURL)
	if !ok {
		return providerName, ""
	}
	return providerName, logoutURL
}

func (h *Handler) auditOIDCLogout(r *http.Request, provider string, idpLogout bool) {
	if h.securityEvent == nil {
		return
	}
	event := map[string]any{"provider": provider, "idp_rp_initiated_logout": idpLogout}
	if identity, ok := middleware.AuthFromContext(r.Context()); ok {
		switch identity.Kind {
		case middleware.SubjectUser:
			event["user_id"] = identity.Subject
		case middleware.SubjectAdmin:
			event["admin_id"] = identity.Subject
		}
	}
	_ = h.securityEvent(r.Context(), "oidc.logout", event)
}

// webTwoFactorPage renders the second-factor prompt.
func (h *Handler) webTwoFactorPage(w http.ResponseWriter, r *http.Request) {
	if _, err := h.pendingLoginChallenge(r); err != nil {
		redirect(w, r, "/server/auth/login")
		return
	}
	h.render(w, r, http.StatusOK, "twofactor", "Two-factor code", nil)
}

// webTwoFactor completes a sign-in waiting on a code.
func (h *Handler) webTwoFactor(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiTwoFactorChallenge(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "twofactor", "Two-factor code", nil, err)
		return
	}

	partial, err := h.pendingLoginChallenge(r)
	if err != nil {
		redirect(w, r, "/server/auth/login")
		return
	}
	code := formValue(r, "code")
	switch partial.AccountType {
	case "admin":
		if h.admin == nil {
			redirect(w, r, "/server/auth/login")
			return
		}
		mayComplete, policyErr := h.adminMFAMethodMayCompleteForEnrollment(r.Context(), partial.AccountID, "totp")
		if policyErr != nil {
			h.renderErr(w, r, "twofactor", "Two-factor code", nil, policyErr)
			return
		}
		if !mayComplete {
			h.renderErr(w, r, "twofactor", "Two-factor code", nil, service.ErrInvalidCredentials)
			return
		}
		token, account, completeErr := h.admin.CompleteLoginTwoFactor(r.Context(), partialToken(r), code)
		if completeErr != nil {
			h.renderErr(w, r, "twofactor", "Two-factor code", nil, completeErr)
			return
		}
		admin.SetSessionCookie(w, r, h.config, token, h.isHTTPS)
		h.clearPartialSession(w, r)
		h.rotateCSRFCookie(w, r)
		if account.MustChangePassword {
			redirect(w, r, "/server/auth/password/change-required")
			return
		}
		redirect(w, r, h.config.AdminBasePath()+"/")
		return
	case "user":
		claimed, _, completeErr := h.svc.CompletePartialTwoFactor(r.Context(), partialToken(r), code)
		if completeErr != nil {
			h.renderErr(w, r, "twofactor", "Two-factor code", nil, completeErr)
			return
		}
		token, sessionErr := h.svc.OpenSessionAfterPartialTwoFactor(r.Context(), claimed)
		if sessionErr != nil {
			h.renderErr(w, r, "twofactor", "Two-factor code", nil, sessionErr)
			return
		}
		h.setSession(w, r, token)
	default:
		redirect(w, r, "/server/auth/login")
		return
	}
	h.clearPartialSession(w, r)
	h.rotateCSRFCookie(w, r)
	redirect(w, r, "/users")
}

// webUseLoginRecovery spends a one-time recovery key while completing the
// password-verified challenge and redirects the account to its own security page.
func (h *Handler) webUseLoginRecovery(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiUseLoginRecovery(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "twofactor", "Recovery key", nil, err)
		return
	}
	partial, err := h.pendingLoginChallenge(r)
	if err != nil {
		redirect(w, r, "/server/auth/login")
		return
	}
	key := formValue(r, "recovery_key")
	switch partial.AccountType {
	case "admin":
		if h.admin == nil {
			redirect(w, r, "/server/auth/login")
			return
		}
		token, account, _, completeErr := h.admin.CompleteLoginRecovery(r.Context(), partialToken(r), key)
		if completeErr != nil {
			h.renderErr(w, r, "twofactor", "Recovery key", nil, completeErr)
			return
		}
		admin.SetSessionCookie(w, r, h.config, token, h.isHTTPS)
		redirect(w, r, h.config.AdminBasePath()+"/"+account.Username+"/profile/security")
	case "user":
		claimed, _, _, completeErr := h.svc.CompletePartialRecovery(r.Context(), partialToken(r), key)
		if completeErr != nil {
			h.renderErr(w, r, "twofactor", "Recovery key", nil, completeErr)
			return
		}
		token, sessionErr := h.svc.OpenSessionAfterPartialTwoFactor(r.Context(), claimed)
		if sessionErr != nil {
			h.renderErr(w, r, "twofactor", "Recovery key", nil, sessionErr)
			return
		}
		h.setSession(w, r, token)
		redirect(w, r, "/users/security")
	default:
		redirect(w, r, "/server/auth/login")
	}
	h.clearPartialSession(w, r)
	h.rotateCSRFCookie(w, r)
}

func partialToken(r *http.Request) string {
	cookie, err := r.Cookie(partialSessionCookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (h *Handler) pendingLoginChallenge(r *http.Request) (store.PartialSession, error) {
	return h.svc.PendingLoginChallenge(r.Context(), partialToken(r))
}

func (h *Handler) setPartialSession(w http.ResponseWriter, r *http.Request, token string) {
	seconds := int(h.config.Server.Auth.PartialSessionTTL.Duration().Seconds())
	http.SetCookie(w, &http.Cookie{
		Name:     partialSessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   seconds,
		HttpOnly: true,
		Secure:   h.cookieSecure(h.config.Server.Session.Secure, r),
		SameSite: sameSite(h.config.Server.Session.SameSite),
	})
}

func (h *Handler) clearPartialSession(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     partialSessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.cookieSecure(h.config.Server.Session.Secure, r),
		SameSite: sameSite(h.config.Server.Session.SameSite),
	})
}

// webForgotPage renders the password-reset request form.
func (h *Handler) webForgotPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiForgotPasswordForm(w, r)
		return
	}
	h.render(w, r, http.StatusOK, "forgot", "Reset your password", nil)
}

// webForgot issues a reset token.
//
// The visitor is sent to the same confirmation whether or not an account
// matched, so the page cannot be used to test which addresses exist.
func (h *Handler) webForgot(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiPasswordForgot(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "forgot", "Reset your password", nil, err)
		return
	}
	if _, _, err := h.svc.StartPasswordReset(r.Context(), formValue(r, "identifier")); err != nil {
		h.renderErr(w, r, "forgot", "Reset your password", nil, err)
		return
	}
	h.render(w, r, http.StatusOK, "message", "Check your email", messageData{
		Body:     "If that account exists, a reset link is on its way.",
		LinkURL:  "/server/auth/login",
		LinkText: "Back to sign in",
	})
}

// webResetPage renders the new-password form.
func (h *Handler) webResetPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiResetPasswordForm(w, r)
		return
	}
	h.render(w, r, http.StatusOK, "reset", "Choose a new password", resetData{
		Token: r.URL.Query().Get("token"),
	})
}

// webReset sets a new password from a reset token.
func (h *Handler) webReset(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiPasswordReset(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "reset", "Choose a new password", resetData{}, err)
		return
	}

	token := formValue(r, "token")
	if err := h.svc.CompletePasswordReset(r.Context(), token, r.PostFormValue("password"), h.clientIP(r)); err != nil {
		h.renderErr(w, r, "reset", "Choose a new password", resetData{Token: token}, err)
		return
	}
	redirect(w, r, "/server/auth/login")
}

// webVerify confirms an email address from a link.
func (h *Handler) webVerify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if wantsFrontendJSON(r) {
		if r.Method == http.MethodGet {
			h.apiEmailVerifyForm(w, r)
			return
		}
		if r.Method == http.MethodPost {
			request := r.Clone(r.Context())
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.PostForm = url.Values{"token": {r.PathValue("code")}}
			request.Form = request.PostForm
			h.apiEmailVerify(w, request)
			return
		}
		http.NotFound(w, r)
		return
	}
	token := r.PathValue("code")
	if r.Method == http.MethodGet {
		if err := h.svc.ValidateEmailVerification(r.Context(), token); err != nil &&
			(h.admin == nil || h.admin.ValidateEmailVerification(r.Context(), token) != nil) {
			http.NotFound(w, r)
			return
		}
		h.render(w, r, http.StatusOK, "verify", i18n.Translate(h.requestLanguage(w, r), "public.pages.verify"), verificationData{Token: token})
		return
	}
	if r.Method != http.MethodPost || parseForm(r) != nil {
		http.NotFound(w, r)
		return
	}
	if _, err := h.svc.CompleteEmailVerification(r.Context(), token); err != nil {
		if h.admin == nil || h.admin.CompleteEmailVerification(r.Context(), token) != nil {
			http.NotFound(w, r)
			return
		}
	}
	redirect(w, r, "/server/auth/verify/complete")
}

func (h *Handler) webVerifyComplete(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if wantsFrontendJSON(r) {
		http.NotFound(w, r)
		return
	}
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "message", i18n.Translate(lang, "public.pages.email_verified_title"), messageData{
		Body:     i18n.Translate(lang, "public.pages.email_verified_body"),
		LinkURL:  "/users",
		LinkText: i18n.Translate(lang, "nav.profile"),
	})
}

// webAccountPage renders the caller's profile form.
func (h *Handler) webAccountPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiMe(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	account, err := h.svc.User(r.Context(), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Profile", messageData{}, err)
		return
	}
	h.render(w, r, http.StatusOK, "account", "Profile", accountData{User: h.requestUserView(r, account)})
}

// webSaveAccount writes the caller's profile.
func (h *Handler) webSaveAccount(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", "Profile", messageData{}, err)
		return
	}

	account, err := h.svc.UpdateProfile(r.Context(), c.UserID, service.ProfileInput{
		DisplayName:       formValue(r, "display_name"),
		Bio:               formValue(r, "bio"),
		Location:          formValue(r, "location"),
		Website:           formValue(r, "website"),
		Timezone:          formValue(r, "timezone"),
		NotificationEmail: formValue(r, "notification_email"),
		Visibility:        formValue(r, "visibility"),
		OrgVisibility:     formBool(r, "org_visibility"),
	})
	if err != nil {
		current, loadErr := h.svc.User(r.Context(), c.UserID)
		if loadErr != nil {
			h.renderErr(w, r, "message", "Profile", messageData{}, err)
			return
		}
		h.renderErr(w, r, "account", "Profile", accountData{User: h.requestUserView(r, current)}, err)
		return
	}
	_ = account
	redirect(w, r, "/users")
}

func (h *Handler) webUploadAvatar(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if _, err := h.uploadAvatar(r, func(data []byte) (any, error) { return h.svc.UploadUserAvatar(r.Context(), c.UserID, data) }); err != nil {
		h.renderErr(w, r, "message", "Profile", messageData{}, err)
		return
	}
	redirect(w, r, "/users")
}

func (h *Handler) webSelectAvatar(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", "Profile", messageData{}, err)
		return
	}
	if _, err := h.svc.SetUserAvatar(r.Context(), c.UserID, formValue(r, "type")); err != nil {
		h.renderErr(w, r, "message", "Profile", messageData{}, err)
		return
	}
	redirect(w, r, "/users")
}

// webSettingsPage renders the caller's preferences.
func (h *Handler) webSettingsPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiPreferences(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	prefs, err := h.svc.Preferences(r.Context(), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Settings", messageData{}, err)
		return
	}
	h.render(w, r, http.StatusOK, "settings", "Settings", newPrefsView(prefs))
}

// webSaveSettings writes the caller's preferences.
func (h *Handler) webSaveSettings(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", "Settings", messageData{}, err)
		return
	}

	stored, err := h.svc.Preferences(r.Context(), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Settings", messageData{}, err)
		return
	}

	submitted := prefsView{
		ShowEmail:     formBool(r, "show_email"),
		ShowActivity:  formBool(r, "show_activity"),
		ShowOrgs:      formBool(r, "show_orgs"),
		Searchable:    formBool(r, "searchable"),
		EmailSecurity: formBool(r, "email_security"),
		EmailOrg:      formBool(r, "email_org"),
		EmailProduct:  formBool(r, "email_product"),
		Theme:         formValue(r, "theme"),
		FontSize:      formValue(r, "font_size"),
		ReduceMotion:  formBool(r, "reduce_motion"),
		DateFormat:    formValue(r, "date_format"),
		TimeFormat:    formValue(r, "time_format"),
	}
	if !validDateTimePreferences(submitted.DateFormat, submitted.TimeFormat) {
		h.renderErr(w, r, "settings", "Settings", submitted, errors.New("choose valid date and time formats"))
		return
	}
	if err = h.svc.SavePreferences(r.Context(), submitted.apply(stored)); err != nil {
		h.renderErr(w, r, "settings", "Settings", submitted, err)
		return
	}
	redirect(w, r, "/users/settings")
}

// webSecurityPage renders sessions, tokens and second-factor state.
func (h *Handler) webSecurityPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiSecurity(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	data, err := h.securityData(w, r, c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Security", messageData{}, err)
		return
	}
	h.render(w, r, http.StatusOK, "security", "Security", data)
}

// webRevokePasskey removes one of the caller's own credentials after a
// password recheck, then returns to the security page.
func (h *Handler) webRevokePasskey(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiDeletePasskey(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	passkeyID, ok := pathID(r, "passkey_id")
	if !ok || strings.TrimSpace(r.PostFormValue("current_password")) == "" {
		h.renderErr(w, r, "message", "Security", messageData{}, service.ErrValidation)
		return
	}
	if err := h.svc.RevokePasskey(r.Context(), c.UserID, passkeyID, r.PostFormValue("current_password")); err != nil {
		data, loadErr := h.securityData(w, r, c.UserID)
		if loadErr != nil {
			h.renderErr(w, r, "message", "Security", messageData{}, loadErr)
			return
		}
		h.renderErr(w, r, "security", "Security", data, err)
		return
	}
	redirect(w, r, "/users/security")
}

// webTokensPage renders token management as its own page and keeps the JSON
// representation identical to the token collection API.
func (h *Handler) webTokensPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		if r.URL.Path == "/server/preferences/tokens" {
			_ = apierror.SendErrorCode(w, apierror.CodeNotAcceptable)
			return
		}
		h.apiListTokens(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	tokens, err := h.svc.ListTokens(r.Context(), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "API tokens", messageData{}, err)
		return
	}
	prefs, err := h.svc.Preferences(r.Context(), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "API tokens", messageData{}, err)
		return
	}
	lang, zone := h.userAgentDisplaySettings(w, r, c.UserID)
	tokenRows := make([]tokenPageRow, 0, len(tokens))
	for _, token := range tokens {
		tokenRows = append(tokenRows, tokenPageRow{
			tokenView:      newTokenView(token),
			CreatedAtView:  userDateTimeView(token.CreatedAt, lang, zone, prefs.DateFormat, prefs.TimeFormat),
			LastUsedAtView: userDateTimeView(token.LastUsedAt, lang, zone, prefs.DateFormat, prefs.TimeFormat),
			ExpiresAtView:  userDateTimeView(token.ExpiresAt, lang, zone, prefs.DateFormat, prefs.TimeFormat),
			HasExpiresAt:   !token.ExpiresAt.IsZero(),
		})
	}
	orgs, err := h.svc.OrgsForUser(r.Context(), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "API tokens", messageData{}, err)
		return
	}
	createdSecret := h.takeTokenView(w, r, c.UserID)
	h.render(w, r, http.StatusOK, "tokens", "API tokens", tokenPageData{
		Tokens:        tokenRows,
		Orgs:          orgViews(orgs),
		IsPreferences: r.URL.Path == "/server/preferences/tokens",
		CreatedSecret: createdSecret,
	})
}

func userDateTimeView(value time.Time, lang string, zone *time.Location, dateFormat, timeFormat string) tokenPageTimeView {
	if value.IsZero() {
		return tokenPageTimeView{}
	}
	return tokenPageTimeView{
		Display: commonformat.FormatTimeWithPreferences(value, lang, zone, dateFormat, timeFormat),
		RFC3339: value.UTC().Format(time.RFC3339),
	}
}

// securityData collects everything the security page shows.
func (h *Handler) securityData(w http.ResponseWriter, r *http.Request, userID int64) (securityData, error) {
	account, err := h.svc.User(r.Context(), userID)
	if err != nil {
		return securityData{}, err
	}
	enabled, err := h.svc.TwoFactorEnabled(r.Context(), userID)
	if err != nil {
		return securityData{}, err
	}
	sessions, err := h.svc.ListSessions(r.Context(), userID)
	if err != nil {
		return securityData{}, err
	}
	tokens, err := h.svc.ListTokens(r.Context(), userID)
	if err != nil {
		return securityData{}, err
	}
	orgs, err := h.svc.OrgsForUser(r.Context(), userID)
	if err != nil {
		return securityData{}, err
	}
	passkeys, err := h.svc.ListPasskeys(r.Context(), userID)
	if err != nil {
		return securityData{}, err
	}
	prefs, err := h.svc.Preferences(r.Context(), userID)
	if err != nil {
		return securityData{}, err
	}
	lang, zone := h.userAgentDisplaySettings(w, r, userID)
	passkeyRows := make([]securityPasskeyPageRow, 0, len(passkeys))
	for _, passkey := range passkeys {
		lastUsedAt := time.Time{}
		if passkey.LastUsedAt != nil {
			lastUsedAt = *passkey.LastUsedAt
		}
		passkeyRows = append(passkeyRows, securityPasskeyPageRow{
			PasskeyInfo:    passkey,
			CreatedAtView:  userDateTimeView(passkey.CreatedAt, lang, zone, prefs.DateFormat, prefs.TimeFormat),
			LastUsedAtView: userDateTimeView(lastUsedAt, lang, zone, prefs.DateFormat, prefs.TimeFormat),
		})
	}
	sessionRows := make([]securitySessionPageRow, 0, len(sessions))
	for _, session := range sessions {
		sessionRows = append(sessionRows, securitySessionPageRow{
			Session:        session,
			LastActiveView: userDateTimeView(session.LastActive, lang, zone, prefs.DateFormat, prefs.TimeFormat),
		})
	}

	return securityData{
		Email:            account.Email,
		EmailVerified:    account.EmailVerified,
		TwoFactorEnabled: enabled,
		Passkeys:         passkeyRows,
		Sessions:         sessionRows,
		Tokens:           tokenViews(tokens),
		Orgs:             orgViews(orgs),
	}, nil
}

// webChangePassword replaces the caller's password.
func (h *Handler) webChangePassword(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiChangePassword(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", "Security", messageData{}, err)
		return
	}

	err := h.svc.ChangePassword(r.Context(), c.UserID,
		r.PostFormValue("current_password"), r.PostFormValue("new_password"), h.clientIP(r))
	if err != nil {
		data, loadErr := h.securityData(w, r, c.UserID)
		if loadErr != nil {
			h.renderErr(w, r, "message", "Security", messageData{}, err)
			return
		}
		h.renderErr(w, r, "security", "Security", data, err)
		return
	}

	// Every session ended with the password, including this one.
	h.clearSession(w, r)
	redirect(w, r, "/server/auth/login")
}

func (h *Handler) webRequiredPasswordPage(w http.ResponseWriter, r *http.Request) {
	if h.admin != nil {
		if cookie, err := r.Cookie(admin.SessionCookieName(h.config)); err == nil && cookie.Value != "" {
			account, adminErr := h.admin.CurrentAdminReadOnly(r.Context(), cookie.Value)
			if adminErr == nil {
				if !account.MustChangePassword {
					redirect(w, r, h.config.AdminBasePath()+"/")
					return
				}
				h.render(w, r, http.StatusOK, "passwordchange", i18n.Translate(h.requestLanguage(w, r), "public.pages.choose_password"), nil)
				return
			}
		}
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	required, err := h.svc.PasswordChangeRequired(r.Context(), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Security", messageData{}, err)
		return
	}
	if !required {
		redirect(w, r, "/users")
		return
	}
	h.render(w, r, http.StatusOK, "passwordchange", i18n.Translate(h.requestLanguage(w, r), "public.pages.choose_password"), nil)
}

func (h *Handler) webRequiredPassword(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiRequiredPassword(w, r)
		return
	}
	if h.admin != nil {
		if cookie, err := r.Cookie(admin.SessionCookieName(h.config)); err == nil && cookie.Value != "" {
			account, adminErr := h.admin.CurrentAdmin(r.Context(), cookie.Value)
			if adminErr == nil {
				if err := parseForm(r); err != nil {
					h.renderErr(w, r, "passwordchange", i18n.Translate(h.requestLanguage(w, r), "public.pages.choose_password"), nil, err)
					return
				}
				token, err := h.admin.CompleteRequiredPasswordChange(r.Context(), account.ID, r.PostFormValue("new_password"), true, h.clientIP(r), r.UserAgent())
				if err != nil {
					h.renderErr(w, r, "passwordchange", i18n.Translate(h.requestLanguage(w, r), "public.pages.choose_password"), nil, err)
					return
				}
				admin.SetSessionCookie(w, r, h.config, token, h.isHTTPS)
				h.rotateCSRFCookie(w, r)
				redirect(w, r, h.config.AdminBasePath()+"/")
				return
			}
		}
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "passwordchange", i18n.Translate(h.requestLanguage(w, r), "public.pages.choose_password"), nil, err)
		return
	}
	token, err := h.svc.CompleteRequiredPasswordChange(r.Context(), c.UserID, r.PostFormValue("new_password"), true, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.renderErr(w, r, "passwordchange", i18n.Translate(h.requestLanguage(w, r), "public.pages.choose_password"), nil, err)
		return
	}
	h.setSession(w, r, token)
	h.rotateCSRFCookie(w, r)
	redirect(w, r, "/users")
}

// webTwoFactorStart begins an enrollment and shows the seed once.
func (h *Handler) webTwoFactorStart(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiTwoFactorStart(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", i18n.Translate(h.requestLanguage(w, r), "public.pages.two_factor_auth"), messageData{}, err)
		return
	}
	enrollment, err := h.svc.StartTwoFactor(r.Context(), c.UserID, r.PostFormValue("current_password"))
	if err != nil {
		h.renderErr(w, r, "message", i18n.Translate(h.requestLanguage(w, r), "public.pages.two_factor_auth"), messageData{
			LinkURL:  "/users/security",
			LinkText: "Back to security",
		}, err)
		return
	}

	h.render(w, r, http.StatusOK, "secret", i18n.Translate(h.requestLanguage(w, r), "public.pages.two_factor_auth"), secretData{
		Secret:     enrollment.Secret,
		ConfirmURL: "/users/security/2fa/verify",
		LinkURL:    "/users/security",
		LinkText:   "Back to security",
	})
}

// webTwoFactorConfirm proves an enrollment with a code.
func (h *Handler) webTwoFactorConfirm(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiTwoFactorConfirm(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", i18n.Translate(h.requestLanguage(w, r), "public.pages.two_factor_auth"), messageData{}, err)
		return
	}
	confirmation, err := h.svc.ConfirmTwoFactor(r.Context(), c.UserID, formValue(r, "code"))
	if err != nil {
		h.renderErr(w, r, "message", i18n.Translate(h.requestLanguage(w, r), "public.pages.two_factor_auth"), messageData{
			LinkURL:  "/users/security",
			LinkText: "Back to security",
		}, err)
		return
	}
	h.render(w, r, http.StatusOK, "secret", i18n.Translate(h.requestLanguage(w, r), "public.pages.save_recovery_keys"), secretData{
		Extra:             confirmation.RecoveryKeys,
		AcknowledgementID: confirmation.AcknowledgementID,
		ExtraTitle:        i18n.Translate(h.requestLanguage(w, r), "public.pages.recovery_keys"),
		AcknowledgeURL:    "/users/security/recovery-keys/ack",
		LinkURL:           "/users/security",
		LinkText:          "Back to security",
	})
}

// webTwoFactorAcknowledge activates the pending factor only after the browser
// form explicitly confirms that its one-time recovery keys were saved.
func (h *Handler) webTwoFactorAcknowledge(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiTwoFactorAcknowledge(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	title := i18n.Translate(h.requestLanguage(w, r), "public.pages.save_recovery_keys")
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", title, messageData{
			LinkURL:  "/users/security",
			LinkText: "Back to security",
		}, err)
		return
	}
	if !formBool(r, "acknowledged") {
		h.render(w, r, http.StatusBadRequest, "message", title, messageData{
			Body:     i18n.Translate(h.requestLanguage(w, r), "public.pages.recovery_keys_ack_required"),
			LinkURL:  "/users/security",
			LinkText: i18n.Translate(h.requestLanguage(w, r), "public.pages.security"),
		})
		return
	}
	if err := h.svc.AcknowledgeTwoFactorFromIP(r.Context(), c.UserID, r.PostFormValue("acknowledgement_id"), h.clientIP(r)); err != nil {
		h.renderErr(w, r, "message", title, messageData{
			LinkURL:  "/users/security",
			LinkText: "Back to security",
		}, err)
		return
	}
	redirect(w, r, "/users/security")
}

// webTwoFactorDisable removes an enrollment.
func (h *Handler) webTwoFactorDisable(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiTwoFactorDisable(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", "Security", messageData{}, err)
		return
	}
	if err := h.svc.DisableTwoFactorFromIP(r.Context(), c.UserID, r.PostFormValue("password"), h.clientIP(r)); err != nil {
		data, loadErr := h.securityData(w, r, c.UserID)
		if loadErr != nil {
			h.renderErr(w, r, "message", "Security", messageData{}, err)
			return
		}
		h.renderErr(w, r, "security", "Security", data, err)
		return
	}
	redirect(w, r, "/users/security")
}

// webRegenerateRecoveryKeys replaces the one-time recovery keys and displays
// their plaintext values only in the immediate no-store response.
func (h *Handler) webRegenerateRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiRegenerateRecoveryKeys(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	title := i18n.Translate(h.requestLanguage(w, r), "public.pages.recovery_keys")
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", title, messageData{}, err)
		return
	}
	codes, err := h.svc.RegenerateRecoveryKeys(r.Context(), c.UserID, r.PostFormValue("current_password"), r.PostFormValue("totp_code"))
	if err != nil {
		data, loadErr := h.securityData(w, r, c.UserID)
		if loadErr != nil {
			h.renderErr(w, r, "message", title, messageData{}, err)
			return
		}
		h.renderErr(w, r, "security", title, data, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.render(w, r, http.StatusOK, "secret", title, secretData{
		Extra:      codes,
		ExtraTitle: title,
		LinkURL:    "/users/security",
		LinkText:   i18n.Translate(h.requestLanguage(w, r), "public.pages.security"),
	})
}

// webRevokeSession ends one of the caller's sessions.
func (h *Handler) webRevokeSession(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiRevokeSession(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	id := r.PathValue("session_id")
	if id == "" {
		h.render(w, r, http.StatusNotFound, "message", "Not found", messageData{
			LinkURL:  "/users/security",
			LinkText: "Back to security",
		})
		return
	}
	if err := h.svc.RevokeSession(r.Context(), c.UserID, id); err != nil {
		h.renderErr(w, r, "message", "Security", messageData{
			LinkURL:  "/users/security",
			LinkText: "Back to security",
		}, err)
		return
	}
	redirect(w, r, "/users/security")
}

// webIssueToken creates an API token and shows the secret once.
func (h *Handler) webIssueToken(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiIssueToken(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", "API token", messageData{}, err)
		return
	}

	access, err := h.svc.AccessBySlug(r.Context(), formValue(r, "org"), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "API token", messageData{
			LinkURL:  "/users/tokens",
			LinkText: "Back to tokens",
		}, err)
		return
	}

	issued, err := h.svc.IssueToken(r.Context(), c.UserID, service.IssueTokenInput{
		Name:       formValue(r, "name"),
		OrgID:      access.Org.ID,
		Capability: formValue(r, "capability"),
		Role:       formValue(r, "role"),
		Scope:      formValue(r, "scope"),
		ExpiresIn:  time.Duration(tokenExpiryDays(r)) * 24 * time.Hour,
	})
	if err != nil {
		h.renderErr(w, r, "message", "API token", messageData{
			LinkURL:  "/users/tokens",
			LinkText: "Back to tokens",
		}, err)
		return
	}

	h.setTokenView(w, r, c.UserID, issued.Token.ID, issued.Secret)
	redirect(w, r, "/users/tokens")
}

func tokenExpiryDays(r *http.Request) int {
	selected, _ := strconv.Atoi(formValue(r, "expires_in_days"))
	custom, _ := strconv.Atoi(formValue(r, "custom_expiry_days"))
	if custom != 0 {
		return custom
	}
	return selected
}

// webRevokeToken revokes one of the caller's tokens.
func (h *Handler) webRevokeToken(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiRevokeToken(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "token_id")
	if !ok {
		h.render(w, r, http.StatusNotFound, "message", "Not found", messageData{
			LinkURL:  "/users/security",
			LinkText: "Back to security",
		})
		return
	}
	if err := h.svc.RevokeToken(r.Context(), c.UserID, id); err != nil {
		h.renderErr(w, r, "message", "Security", messageData{
			LinkURL:  "/users/tokens",
			LinkText: "Back to tokens",
		}, err)
		return
	}
	redirect(w, r, "/users/tokens")
}

// webRotateToken replaces a user's token secret and displays it once.
func (h *Handler) webRotateToken(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiRotateToken(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", "API token", messageData{}, err)
		return
	}
	id, ok := pathID(r, "token_id")
	if !ok {
		notFound(w)
		return
	}
	issued, err := h.svc.RotateToken(r.Context(), c.UserID, id)
	if err != nil {
		h.renderErr(w, r, "message", "API token", messageData{}, err)
		return
	}
	h.setTokenView(w, r, c.UserID, issued.Token.ID, issued.Secret)
	redirect(w, r, "/users/tokens")
}

// webProfile renders a public vanity profile.
func (h *Handler) webProfile(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiUserProfile(w, r)
		return
	}
	profile, err := h.svc.UserProfile(r.Context(), r.PathValue("username"), viewerID(r))
	if err != nil {
		h.renderErr(w, r, "message", "Not found", messageData{}, err)
		return
	}
	if h.trackingOverlayRequest(r) {
		profile.Email = ""
		if strings.HasPrefix(profile.AvatarURL, "https://www.gravatar.com/") {
			profile.AvatarURL = "/static/icons/icon-128.png"
		}
	}
	h.render(w, r, http.StatusOK, "profile", profile.Username, profile)
}

// webOrgsPage lists the caller's organizations.
func (h *Handler) webOrgsPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiListOrgs(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	orgs, err := h.svc.OrgsForUser(r.Context(), c.UserID)
	title := i18n.Translate(h.requestLanguage(w, r), "public.organizations.title")
	if err != nil {
		h.renderErr(w, r, "message", title, messageData{}, err)
		return
	}

	mode := h.svc.CreationMode()
	h.render(w, r, http.StatusOK, "orgs", title, orgsData{
		Orgs:           orgViews(orgs),
		CanCreate:      mode.SelfServiceAllowed() || mode.InviteAllowed(),
		InviteRequired: !mode.SelfServiceAllowed() && mode.InviteAllowed(),
	})
}

// webCreateOrg starts a shared organization.
func (h *Handler) webCreateOrg(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", "Organizations", messageData{}, err)
		return
	}

	org, err := h.svc.CreateOrg(r.Context(), c.UserID, service.CreateOrgInput{
		Slug:        formValue(r, "slug"),
		Name:        formValue(r, "name"),
		Description: formValue(r, "description"),
		InviteCode:  formValue(r, "invite"),
	})
	if err != nil {
		h.renderErr(w, r, "message", "Organizations", messageData{
			LinkURL:  "/orgs",
			LinkText: "Your organizations",
		}, err)
		return
	}
	redirect(w, r, "/orgs/"+org.Slug)
}

// webAcceptInvite joins the caller to an organization.
func (h *Handler) webAcceptInvite(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	org, err := h.svc.AcceptInvite(r.Context(), c.UserID, r.PathValue("code"))
	if err != nil {
		h.renderErr(w, r, "message", "Invitation", messageData{
			LinkURL:  "/orgs",
			LinkText: "Your organizations",
		}, err)
		return
	}
	redirect(w, r, "/orgs/"+org.Slug)
}

// webOrgPage renders an organization's members, invitations and domains.
func (h *Handler) webOrgPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiOrg(w, r)
		return
	}
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	data, err := h.orgPageData(w, r, c, access)
	if err != nil {
		h.renderErr(w, r, "message", access.Org.Name, messageData{}, err)
		return
	}
	h.render(w, r, http.StatusOK, "org", access.Org.Name, data)
}

// orgPageData collects everything the organization page shows.
//
// A listing the caller's role does not reach is left empty rather than
// failing the page, so a viewer sees what they may see and learns
// nothing about the rest.
func (h *Handler) orgPageData(w http.ResponseWriter, r *http.Request, c caller, access service.OrgAccess) (orgData, error) {
	data := orgData{
		Org:              newOrgView(access.Org),
		Role:             string(access.Role),
		CanManageMembers: access.Can(user.PermMembersManage),
		CanManageTokens:  access.Can(user.PermTokensManage),
		CanSettings:      access.Can(user.PermOrgSettings),
		CanManageZones:   access.Can(user.PermZonesManage),
	}
	if data.CanManageTokens {
		tokens, _, tokenErr := h.svc.ListOrgTokensPage(r.Context(), access.Org.ID, c.UserID, 100, 0)
		if tokenErr != nil {
			return orgData{}, tokenErr
		}
		data.Tokens = tokenViews(tokens)
	}
	lang, displayZone := h.userAgentDisplaySettings(w, r, c.UserID)
	prefs, err := h.svc.Preferences(r.Context(), c.UserID)
	if err != nil {
		return orgData{}, err
	}

	members, err := h.svc.Members(r.Context(), access.Org.ID, c.UserID)
	if err != nil {
		return orgData{}, err
	}
	for _, m := range members {
		member := memberView{
			UserID: m.UserID, Username: m.Username, Role: m.Role, JoinedAt: m.CreatedAt,
		}
		data.Members = append(data.Members, orgMemberPageRow{
			Member:   member,
			JoinedAt: userDateTimeView(m.CreatedAt, lang, displayZone, prefs.DateFormat, prefs.TimeFormat),
		})
	}

	if data.CanManageMembers {
		invites, inviteErr := h.svc.ListInvites(r.Context(), access.Org.ID, c.UserID)
		if inviteErr != nil {
			return orgData{}, inviteErr
		}
		for _, inv := range invites {
			data.Invites = append(data.Invites, orgInvitePageRow{
				Invite:    newInviteView(inv),
				ExpiresAt: userDateTimeView(inv.ExpiresAt, lang, displayZone, prefs.DateFormat, prefs.TimeFormat),
			})
		}
	}

	domains, err := h.svc.ListDomains(r.Context(), access.Org.ID, c.UserID)
	if err != nil {
		return orgData{}, err
	}
	for _, d := range domains {
		data.Domains = append(data.Domains, newDomainView(d))
	}

	data.Zones, err = h.svc.ListZones(r.Context(), access.Org.ID, c.UserID)
	if err != nil {
		return orgData{}, err
	}
	if data.CanManageZones {
		data.ZoneTemplates, err = h.svc.ZoneTemplates(r.Context(), access.Org.ID, c.UserID)
		if err != nil {
			return orgData{}, err
		}
	}

	return data, nil
}

// webSaveOrg writes an organization's profile and visibility.
func (h *Handler) webSaveOrg(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", access.Org.Name, messageData{}, err)
		return
	}

	_, err := h.svc.UpdateOrg(r.Context(), access.Org.ID, c.UserID, service.CreateOrgInput{
		Slug:        access.Org.Slug,
		Name:        formValue(r, "name"),
		Description: formValue(r, "description"),
		Website:     formValue(r, "website"),
		Location:    formValue(r, "location"),
	})
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	if visibility := formValue(r, "visibility"); visibility != "" && visibility != access.Org.Visibility {
		if err = h.svc.SetOrgVisibility(r.Context(), access.Org.ID, c.UserID, visibility); err != nil {
			h.orgError(w, r, access, err)
			return
		}
	}
	redirect(w, r, "/orgs/"+access.Org.Slug)
}

func (h *Handler) webUploadOrgAvatar(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if !access.Can(user.PermOrgSettings) {
		h.renderErr(w, r, "message", access.Org.Name, messageData{}, service.ErrForbidden)
		return
	}
	if _, err := h.uploadAvatar(r, func(data []byte) (any, error) {
		return h.svc.UploadOrgAvatar(r.Context(), access.Org.Slug, c.UserID, data)
	}); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug)
}

func (h *Handler) webSelectOrgAvatar(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if !access.Can(user.PermOrgSettings) {
		h.renderErr(w, r, "message", access.Org.Name, messageData{}, service.ErrForbidden)
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", access.Org.Name, messageData{}, err)
		return
	}
	if _, err := h.svc.SetOrgAvatar(r.Context(), access.Org.Slug, c.UserID, formValue(r, "type")); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug)
}

// orgError renders a failure on the organization page.
func (h *Handler) orgError(w http.ResponseWriter, r *http.Request, access service.OrgAccess, err error) {
	h.renderErr(w, r, "message", access.Org.Name, messageData{
		LinkURL:  "/orgs/" + access.Org.Slug,
		LinkText: "Back to " + access.Org.Name,
	}, err)
}

// webSetMemberRole changes a member's role.
func (h *Handler) webSetMemberRole(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	target, ok := pathID(r, "member_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	if err := h.svc.SetMemberRole(r.Context(), access.Org.ID, c.UserID, target, formValue(r, "role")); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug)
}

// webRemoveMember removes a member.
func (h *Handler) webRemoveMember(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	target, ok := pathID(r, "member_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	if err := h.svc.RemoveMember(r.Context(), access.Org.ID, c.UserID, target); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug)
}

// webCreateInvite issues an invitation and shows its code once.
func (h *Handler) webCreateInvite(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}

	maxUses, _ := strconv.Atoi(formValue(r, "max_uses"))
	result, err := h.svc.InviteMember(r.Context(), access.Org.ID, c.UserID, service.InviteInput{
		Email:   formValue(r, "email"),
		Role:    formValue(r, "role"),
		MaxUses: maxUses,
	})
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}

	h.render(w, r, http.StatusOK, "secret", "Invitation", secretData{
		Secret:   result.Code,
		LinkURL:  "/orgs/" + access.Org.Slug,
		LinkText: "Back to " + access.Org.Name,
	})
}

// webRevokeInvite withdraws an invitation.
func (h *Handler) webRevokeInvite(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "invite_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	if err := h.svc.RevokeInvite(r.Context(), access.Org.ID, c.UserID, id); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug)
}

// webAudit renders an organization's audit trail.
func (h *Handler) webAudit(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiOrgAudit(w, r)
		return
	}
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	entries, err := h.svc.OrgAudit(r.Context(), access.Org.ID, c.UserID, maxAuditPage, 0)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	lang, displayZone := h.userAgentDisplaySettings(w, r, c.UserID)
	prefs, err := h.svc.Preferences(r.Context(), c.UserID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	rows := make([]auditPageRow, 0, len(entries))
	for _, entry := range entries {
		rows = append(rows, auditPageRow{
			Entry:     entry,
			CreatedAt: userDateTimeView(entry.CreatedAt, lang, displayZone, prefs.DateFormat, prefs.TimeFormat),
		})
	}
	h.render(w, r, http.StatusOK, "audit", "Audit log", auditData{
		Slug:    access.Org.Slug,
		Entries: rows,
	})
}

// webSaveDomain changes what a domain is used for.
func (h *Handler) webSaveDomain(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	domain, err := h.svc.OrgDomain(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain"))
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	err = h.svc.SetDomainPurpose(r.Context(), access.Org.ID, c.UserID, domain.ID, formValue(r, "purpose"))
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/domains/"+domain.Name)
}
