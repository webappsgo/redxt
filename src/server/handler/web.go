package handler

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/markdown"
	"github.com/webappsgo/redxt/src/common/offline"
	"github.com/webappsgo/redxt/src/common/tracking"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
)

// csrfTokenLength is the length of a freshly minted double-submit token.
const csrfTokenLength = 32
const partialSessionCookieName = "partial_session"

//go:embed public.css
var publicCSS []byte

// Web returns the server-rendered surface for PART 34, 35 and 36.
//
// Every page is a form that posts to a route on this same mux and is
// answered with a redirect, which is the plain HTML path PART 16
// requires to work before any script is considered.
func (h *Handler) Web() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /assets/app.css", h.webStylesheet)
	mux.HandleFunc("GET /server/tracking.js", h.webTrackingJS)
	mux.HandleFunc("GET /server", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/server/about", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /server/about", h.webAbout)
	mux.HandleFunc("GET /server/terms", h.webTerms)
	mux.HandleFunc("GET /server/help", h.webHelp)
	for _, page := range h.enabledPageEntries("help") {
		mux.HandleFunc("GET "+page.Path, page.Handler(h))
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
		mux.HandleFunc("GET "+page.Path, page.Handler(h))
	}

	mux.HandleFunc("GET /server/auth/login", h.webLoginPage)
	mux.HandleFunc("POST /server/auth/login", h.webLogin)
	mux.HandleFunc("GET /server/auth/register", h.webRegisterPage)
	mux.HandleFunc("POST /server/auth/register", h.webRegister)
	mux.HandleFunc("GET /server/auth/invite/user/{code}", h.webInvitePage)
	mux.HandleFunc("POST /server/auth/logout", h.webLogout)
	mux.HandleFunc("GET /server/auth/2fa", h.webTwoFactorPage)
	mux.HandleFunc("POST /server/auth/2fa", h.webTwoFactor)
	mux.HandleFunc("GET /server/auth/passkey.js", h.webPasskeyLoginScript)
	mux.HandleFunc("POST /server/auth/passkey/challenge", h.webStartPartialPasskeyLogin)
	mux.HandleFunc("POST /server/auth/passkey/verify", h.webCompletePartialPasskeyLogin)
	mux.HandleFunc("POST /server/auth/recovery/use", h.webUseLoginRecovery)
	mux.HandleFunc("GET /server/auth/password/forgot", h.webForgotPage)
	mux.HandleFunc("POST /server/auth/password/forgot", h.webForgot)
	mux.HandleFunc("GET /server/auth/password/reset", h.webResetPage)
	mux.HandleFunc("POST /server/auth/password/reset", h.webReset)
	mux.HandleFunc("GET /server/auth/verify/{code}", h.webVerify)
	mux.HandleFunc("POST /server/auth/verify/{code}", h.webVerify)

	mux.HandleFunc("GET /users", h.webAccountPage)
	mux.HandleFunc("POST /users", h.webSaveAccount)
	mux.HandleFunc("GET /users/account", h.webAccountPage)
	mux.HandleFunc("POST /users/account", h.webSaveAccount)
	mux.HandleFunc("GET /uploads/avatars/{avatar}", h.serveAvatar)
	mux.HandleFunc("POST /users/avatar", h.webUploadAvatar)
	mux.HandleFunc("POST /users/avatar/type", h.webSelectAvatar)
	mux.HandleFunc("GET /users/settings", h.webSettingsPage)
	mux.HandleFunc("POST /users/settings", h.webSaveSettings)
	mux.HandleFunc("GET /users/security", h.webSecurityPage)
	mux.HandleFunc("GET /users/passkeys.js", h.webPasskeyScript)
	mux.HandleFunc("GET /users/tokens", h.webTokensPage)
	mux.HandleFunc("GET /users/notifications", h.webNotifications)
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
	mux.HandleFunc("POST /users/sessions/{session_id}/revoke", h.webRevokeSession)
	mux.HandleFunc("POST /users/tokens", h.webIssueToken)
	mux.HandleFunc("POST /users/tokens/{token_id}/revoke", h.webRevokeToken)
	mux.HandleFunc("POST /users/tokens/{token_id}/rotate", h.webRotateToken)
	mux.HandleFunc("GET /users/{username}", h.webProfile)

	mux.HandleFunc("GET /orgs", h.webOrgsPage)
	mux.HandleFunc("POST /orgs", h.webCreateOrg)
	mux.HandleFunc("POST /users/invites/{code}", h.webAcceptInvite)
	mux.HandleFunc("GET /orgs/{slug}", h.webOrgPage)
	mux.HandleFunc("POST /orgs/{slug}/zones", h.webCreateZone)
	mux.HandleFunc("GET /orgs/{slug}/zones/{zone_id}/history", h.webZoneHistoryPage)
	mux.HandleFunc("GET /orgs/{slug}/zones/{zone_id}/history/{version_id}", h.webZoneVersionPage)
	mux.HandleFunc("POST /orgs/{slug}/zones/{zone_id}/history/{version_id}/restore", h.webRestoreZoneVersion)
	mux.HandleFunc("GET /orgs/{slug}/zones/{zone_id}", h.webZonePage)
	mux.HandleFunc("POST /orgs/{slug}/zones/{zone_id}", h.webUpdateZone)
	mux.HandleFunc("POST /orgs/{slug}/zones/{zone_id}/delete", h.webDeleteZone)
	mux.HandleFunc("POST /orgs/{slug}/zones/{zone_id}/verification", h.webVerifyZone)
	mux.HandleFunc("POST /orgs/{slug}/zones/{zone_id}/records", h.webCreateZoneRecord)
	mux.HandleFunc("POST /orgs/{slug}/zones/{zone_id}/records/{record_id}", h.webUpdateZoneRecord)
	mux.HandleFunc("POST /orgs/{slug}/zones/{zone_id}/records/{record_id}/remove", h.webDeleteZoneRecord)
	mux.HandleFunc("POST /orgs/{slug}/settings", h.webSaveOrg)
	mux.HandleFunc("POST /orgs/{slug}/avatar", h.webUploadOrgAvatar)
	mux.HandleFunc("POST /orgs/{slug}/avatar/type", h.webSelectOrgAvatar)
	mux.HandleFunc("POST /orgs/{slug}/members/{member_id}", h.webSetMemberRole)
	mux.HandleFunc("POST /orgs/{slug}/members/{member_id}/remove", h.webRemoveMember)
	mux.HandleFunc("POST /orgs/{slug}/invites", h.webCreateInvite)
	mux.HandleFunc("POST /orgs/{slug}/invites/{invite_id}/revoke", h.webRevokeInvite)
	mux.HandleFunc("GET /orgs/{slug}/audit", h.webAudit)
	mux.HandleFunc("POST /orgs/{slug}/domains", h.webAddDomain)
	mux.HandleFunc("GET /orgs/{slug}/domains/{domain_id}", h.webDomainPage)
	mux.HandleFunc("POST /orgs/{slug}/domains/{domain_id}", h.webSaveDomain)
	mux.HandleFunc("POST /orgs/{slug}/domains/{domain_id}/verify", h.webVerifyDomain)
	mux.HandleFunc("POST /orgs/{slug}/domains/{domain_id}/remove", h.webRemoveDomain)

	return h.withPrivacySignal(mux)
}

// Index renders the public landing page at / using the same server-side
// page shell and configured project content as the rest of the website.
func (h *Handler) Index() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lang := h.requestLanguage(w, r)
		h.render(w, r, http.StatusOK, "home", h.config.Server.ApplicationName, h.homePage(lang))
	})
}

// WebPrefixes returns the patterns the main router mounts the
// server-rendered surface on.
func (h *Handler) WebPrefixes() []string {
	return []string{
		"/assets/",
		"/server",
		"/server/about",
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
	}
}

// PublicSitemapPages returns anonymous frontend pages served by this
// handler. Authenticated account, organization and token pages are omitted.
func (h *Handler) PublicSitemapPages() []string {
	paths := []string{"/server/about", "/server/terms", "/server/help", "/server/help/mcp", "/server/privacy", "/server/dpo", "/server/preferences", "/server/preferences/sync"}
	for _, entry := range h.enabledPageEntries("help") {
		paths = append(paths, entry.Path)
	}
	for _, entry := range h.enabledPageEntries("preferences") {
		if entry.Path != "/server/preferences/tokens" {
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
	Enabled        func(*Handler) bool
	Handler        func(*Handler) http.HandlerFunc
}

func publicPageRegistry() []pageRegistryEntry {
	return []pageRegistryEntry{
		{Hub: "help", Path: "/server/help/mcp", TitleKey: "public.help.mcp_title", DescriptionKey: "public.help.mcp_description", Order: 1, Enabled: func(*Handler) bool { return true }, Handler: func(h *Handler) http.HandlerFunc { return h.webMCPHelp }},
		{Hub: "preferences", Path: "/server/preferences/tokens", TitleKey: "tokens.title", DescriptionKey: "tokens.lead", Order: 1, Enabled: func(h *Handler) bool { return h.config.Server.Users.Enabled && h.config.Server.Users.Tokens.Enabled }, Handler: func(h *Handler) http.HandlerFunc { return h.webTokensPage }},
		{Hub: "preferences", Path: "/server/preferences/sync", TitleKey: "public.pages.sync_title", DescriptionKey: "public.pages.sync_description", Order: 2, Enabled: func(*Handler) bool { return true }, Handler: func(h *Handler) http.HandlerFunc { return h.webPreferenceSyncPage }},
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
	entries := h.enabledPageEntries(hub)
	pages := make([]helpPageLink, 0, len(entries))
	for _, entry := range entries {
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
	Sections  []helpPage
	MorePages []helpPageLink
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
		Sections:  h.helpPage(lang),
		MorePages: h.registeredPages("help", lang),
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
			{Title: i18n.Translate(lang, "public.about.documentation"), URL: "https://webappsgo-redxt.readthedocs.io"},
			{Title: i18n.Translate(lang, "public.about.official_site"), URL: officialSiteURL()},
		},
	}
}

func (h *Handler) homePage(lang string) homePage {
	links := h.aboutPage(lang).Links
	documentationURL := "https://webappsgo-redxt.readthedocs.io"
	if len(links) > 1 && links[1].URL != "" {
		documentationURL = links[1].URL
	}
	return homePage{
		Title:       h.config.Server.ApplicationName,
		Description: i18n.Translate(lang, "public.home.description"),
		Actions: []homeAction{
			{ID: "login", Label: i18n.Translate(lang, "auth.login"), URL: "/server/auth/login"},
			{ID: "documentation", Label: i18n.Translate(lang, "public.about.documentation"), URL: documentationURL},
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
		{
			ID:       "documentation",
			Title:    i18n.Translate(lang, "public.help.documentation"),
			Text:     i18n.Translate(lang, "public.help.documentation_text"),
			LinkText: i18n.Translate(lang, "public.help.documentation_link"),
			LinkURL:  "https://webappsgo-redxt.readthedocs.io",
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
	return b.String()
}

// csrfToken returns the request's double-submit token, minting and
// setting one when the request carried none.
//
// The token is embedded in the form server-side; keeping the cookie
// readable also supports the frontend's double-submit validation model.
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
func (h *Handler) requestLanguage(w http.ResponseWriter, r *http.Request) string {
	cfg := h.config
	if !cfg.Server.I18n.Enabled {
		return cfg.Server.I18n.DefaultLanguage
	}
	if q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang"))); q != "" {
		if !i18n.IsSupported(q) {
			parts := strings.Split(q, "-")
			if len(parts) > 1 && i18n.IsSupported(parts[0]) {
				q = parts[0]
			} else {
				return i18n.LangFromRequestCookie(r, cfg.Server.I18n.CookieName)
			}
		}
		if h.config.Server.Privacy.Cookies.Preferences.Enabled && readPrivacyConsent(r).Preferences {
			http.SetCookie(w, &http.Cookie{Name: cfg.Server.I18n.CookieName, Value: q, Path: "/", MaxAge: int(cfg.Server.I18n.CookieMaxAge.Duration().Seconds()), Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode})
		}
		return q
	}
	return i18n.LangFromRequestCookie(r, cfg.Server.I18n.CookieName)
}

// page builds the data every template receives.
func (h *Handler) page(w http.ResponseWriter, r *http.Request, title string, data any) template.Page {
	theme := "dark"
	if cookie, err := r.Cookie("theme"); err == nil {
		switch cookie.Value {
		case "dark", "light":
			theme = cookie.Value
		case "auto":
			theme = ""
		}
	}
	p := template.Page{
		Title:                  title,
		Homepage:               r.URL.Path == "/",
		FooterVersion:          version.Version(),
		FooterBuildDateTime:    "unknown",
		AppName:                h.config.Server.ApplicationName,
		APIBase:                h.apiBase(),
		Language:               h.requestLanguage(w, r),
		Languages:              i18n.Languages(),
		Theme:                  theme,
		NextTheme:              nextTheme(theme),
		ToastDuration:          strconv.FormatFloat(h.config.Server.Notifications.WebUI.Duration.Duration().Seconds(), 'f', -1, 64),
		ToastWarningDuration:   strconv.FormatFloat(h.config.Server.Notifications.WebUI.WarningDuration.Duration().Seconds(), 'f', -1, 64),
		ToastPosition:          h.config.Server.Notifications.WebUI.Position,
		ToastRuntimeURL:        "/static/css/runtime.css?v=" + version.AssetStamp() + "-" + h.config.ToastRuntimeStamp(),
		CSRF:                   h.csrfToken(w, r),
		Data:                   data,
		RequestPath:            r.URL.Path,
		OperatorContent:        map[string]htmltemplate.HTML{},
		OperatorContentPresent: map[string]bool{},
		ConsentBanner: h.config.Server.Privacy.Consent.ShowUntilAcknowledged &&
			!readPrivacyConsent(r).Essential,
		ConsentMessage:       h.config.Server.Privacy.Consent.Message,
		ConsentPolicyURL:     h.config.Server.Privacy.Consent.Policy.URL,
		GlobalPrivacyControl: strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1",
		PrivacySignal:        h.privacySignal(r),
		ConsentRequired:      r.URL.Query().Get("consent_required") == "1",
	}
	if epoch := version.BuildEpoch(); epoch != 0 {
		p.FooterBuildDateTime = time.Unix(epoch, 0).UTC().Format("January 02, 2006 at 15:04:05 MST")
	}
	if h.overlayAddresses != nil {
		onion, i2p := h.overlayAddresses()
		p.TorEnabled, p.TorRunning, p.TorExpose = onion != "", onion != "", h.config.Server.Tor.Expose
		p.I2PEnabled, p.I2PRunning = h.config.Server.I2P.Enabled, i2p != ""
		if p.TorExpose {
			p.OnionAddress = onion
		}
		if p.I2PEnabled {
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
	if h.config.Server.Privacy.Cookies.Analytics.Enabled && readPrivacyConsent(r).Analytics && h.privacySignal(r) == "" && !h.trackingOverlayRequest(r) {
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
	if p.MultiUserEnabled {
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
	if !enabled || snippet.Body == "" || !h.config.Server.Privacy.Cookies.Analytics.Enabled || !readPrivacyConsent(r).Analytics || h.privacySignal(r) != "" || h.trackingOverlayRequest(r) {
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
		log.Printf("invalid server.branding.content.%s: %v; using built-in content", name, err)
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
	body, ok := entry.Body.Resolve(h.requestLanguage(httptest.NewRecorder(), r))
	if !ok {
		return "", "", false
	}
	if len(body) > 256*1024 {
		log.Printf("invalid server.branding.content.%s: body exceeds 256 KiB; using built-in content", name)
		return "", "", false
	}
	buildDateTime := "unknown"
	if epoch := version.BuildEpoch(); epoch != 0 {
		buildDateTime = time.Unix(epoch, 0).UTC().Format("January 02, 2006 at 15:04:05 MST")
	}
	values := map[string]string{
		"{current_year}": fmt.Sprint(time.Now().Year()),
		"{project_name}": paths.ProjectName(), "{project_org}": paths.ProjectOrg(), "{app_name}": h.config.Server.ApplicationName,
		"{project_version}": version.Version(), "{build_datetime}": buildDateTime,
		"{onion_address}": "", "{i2p_address}": "",
	}
	if h.overlayAddresses != nil {
		onion, i2p := h.overlayAddresses()
		if onion != "" && h.config.Server.Tor.Expose {
			values["{onion_address}"] = onion
		}
		if i2p != "" && h.config.Server.I2P.Expose {
			values["{i2p_address}"] = i2p
		}
	}
	for key, value := range values {
		body = strings.ReplaceAll(body, key, value)
	}
	if _, err := markdown.RenderOperator(format, body, name == "header" || name == "footer"); err != nil {
		log.Printf("invalid server.branding.content.%s: %v; using built-in content", name, err)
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
	lang := h.requestLanguage(w, r)
	consent := readPrivacyConsent(r)
	data := privacyPageData{
		Privacy:            h.config.Server.Privacy,
		MorePages:          h.registeredPages("preferences", lang),
		ConsentPreferences: h.config.Server.Privacy.Cookies.Preferences.Enabled && consent.Preferences,
		ConsentAnalytics:   h.config.Server.Privacy.Cookies.Analytics.Enabled && consent.Analytics,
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
		for _, name := range []string{"theme", h.config.Server.I18n.CookieName, "cookie_consent", "ccpa_opt_out", "redxt_build"} {
			if name == "" {
				continue
			}
			http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: secure, SameSite: http.SameSiteLaxMode})
		}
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
		if h.config.Server.Privacy.Cookies.Preferences.Enabled {
			state.Preferences = formValue(r, "consent_preferences") == "on"
		}
		if h.config.Server.Privacy.Cookies.Analytics.Enabled {
			state.Analytics = formValue(r, "consent_analytics") == "on"
		}
		state.Timestamp = time.Now().Unix()
		if h.privacyOptOutSignal(r) {
			if h.config.Server.Privacy.Cookies.Preferences.Enabled {
				state.Preferences = false
			}
			if h.config.Server.Privacy.Cookies.Analytics.Enabled {
				state.Analytics = false
			}
		}
		_ = h.recordPrivacyAudit(r, "compliance.consent_updated", map[string]any{
			"consent_type": "cookies", "essential": true,
			"preferences": state.Preferences, "analytics": state.Analytics,
			"policy_version": h.config.Server.Privacy.Consent.Policy.Version,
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
		consentRequired = !h.config.Server.Privacy.Cookies.Preferences.Enabled || !state.Preferences
	}
	if !h.privacyOptOutSignal(r) && h.config.Server.Privacy.Cookies.Preferences.Enabled && state.Preferences {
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
			e.Message = i18n.TranslateFormat(lang, "auth.locked_temporary", map[string]string{"minutes": strconv.FormatInt(minutes, 10)})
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
	RegistrationOpen bool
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
	Passkeys         []service.PasskeyInfo
	Sessions         []model.Session
	Tokens           []tokenView
	Orgs             []orgView
}

type tokenPageData struct {
	Tokens        []tokenView
	Orgs          []orgView
	IsPreferences bool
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
	CanManageMembers bool
	CanManageZones   bool
	CanSettings      bool
	Members          []memberView
	Invites          []inviteView
	Domains          []domainView
	Zones            []model.Zone
}

type zonePageData struct {
	Slug         string
	Zone         model.Zone
	Records      []model.Record
	Verification service.VerificationRecord
	CanEdit      bool
	CanAdmin     bool
}

// domainData is the custom-domain detail payload.
type domainData struct {
	Slug   string
	Domain domainView
	Record service.VerificationRecord
}

// auditData is the audit page payload.
type auditData struct {
	Slug    string
	Entries []model.AuditEntry
}

// webLoginPage renders the sign-in form.
func (h *Handler) webLoginPage(w http.ResponseWriter, r *http.Request) {
	mode := h.svc.RegistrationMode()
	h.render(w, r, http.StatusOK, "login", "Sign in", loginData{
		RegistrationOpen: mode.SelfServiceAllowed() || mode.InviteAllowed(),
	})
}

// webLogin verifies a password and opens a session.
//
// The form is shared between Regular Users and the Server Admin per
// PART 17's isolation rule: the page carries no hint an admin panel
// exists, so a failed Regular User login is retried against the admin
// account space before either is reported as a failure.
func (h *Handler) webLogin(w http.ResponseWriter, r *http.Request) {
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
		if result.TwoFactorPending {
			h.setPartialSession(w, r, result.PartialToken)
			h.rotateCSRFCookie(w, r)
			redirect(w, r, "/server/auth/2fa")
			return
		}
		h.setSession(w, r, result.SessionToken)
		h.rotateCSRFCookie(w, r)
		if result.User.MustChangePassword {
			redirect(w, r, "/users/security?force_password_change=1")
			return
		}
		redirect(w, r, "/users")
		return
	}

	if h.admin != nil {
		token, _, adminErr := h.admin.Login(r.Context(), identifier, password, h.clientIP(r), r.UserAgent())
		if adminErr == nil {
			if partial, pendingErr := h.svc.PendingLoginChallenge(r.Context(), token); pendingErr == nil && partial.AccountType == "admin" {
				h.setPartialSession(w, r, token)
				h.rotateCSRFCookie(w, r)
				redirect(w, r, "/server/auth/2fa")
				return
			}
			admin.SetSessionCookie(w, r, h.config, token, h.isHTTPS)
			h.rotateCSRFCookie(w, r)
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
	h.render(w, r, http.StatusOK, "register", "Create an account", h.registerPageData(""))
}

// webInvitePage renders the registration form with an invite filled in.
func (h *Handler) webInvitePage(w http.ResponseWriter, r *http.Request) {
	h.render(w, r, http.StatusOK, "register", "Create an account",
		h.registerPageData(r.PathValue("code")))
}

// webRegister creates an account.
func (h *Handler) webRegister(w http.ResponseWriter, r *http.Request) {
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
	if token := h.sessionToken(r); token != "" {
		_ = h.svc.Logout(r.Context(), token)
	}
	h.clearSession(w, r)
	h.rotateCSRFCookie(w, r)
	redirect(w, r, "/server/auth/login")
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
		token, _, completeErr := h.admin.CompleteLoginTwoFactor(r.Context(), partialToken(r), code)
		if completeErr != nil {
			h.renderErr(w, r, "twofactor", "Two-factor code", nil, completeErr)
			return
		}
		admin.SetSessionCookie(w, r, h.config, token, h.isHTTPS)
		h.clearPartialSession(w, r)
		h.rotateCSRFCookie(w, r)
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
	h.render(w, r, http.StatusOK, "forgot", "Reset your password", nil)
}

// webForgot issues a reset token.
//
// The visitor is sent to the same confirmation whether or not an account
// matched, so the page cannot be used to test which addresses exist.
func (h *Handler) webForgot(w http.ResponseWriter, r *http.Request) {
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
	h.render(w, r, http.StatusOK, "reset", "Choose a new password", resetData{
		Token: r.URL.Query().Get("token"),
	})
}

// webReset sets a new password from a reset token.
func (h *Handler) webReset(w http.ResponseWriter, r *http.Request) {
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "reset", "Choose a new password", resetData{}, err)
		return
	}

	token := formValue(r, "token")
	if err := h.svc.CompletePasswordReset(r.Context(), token, r.PostFormValue("password")); err != nil {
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
		http.NotFound(w, r)
		return
	}
	token := r.PathValue("code")
	if r.Method == http.MethodGet {
		if err := h.svc.ValidateEmailVerification(r.Context(), token); err != nil {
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
		http.NotFound(w, r)
		return
	}
	h.render(w, r, http.StatusOK, "message", "Email verified", messageData{
		Body:     "Your email address is confirmed.",
		LinkURL:  "/users",
		LinkText: "Your profile",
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
	data, err := h.securityData(r, c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Security", messageData{}, err)
		return
	}
	h.render(w, r, http.StatusOK, "security", "Security", data)
}

// webRevokePasskey removes one of the caller's own credentials after a
// password recheck, then returns to the security page.
func (h *Handler) webRevokePasskey(w http.ResponseWriter, r *http.Request) {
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
		data, loadErr := h.securityData(r, c.UserID)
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
	orgs, err := h.svc.OrgsForUser(r.Context(), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "API tokens", messageData{}, err)
		return
	}
	h.render(w, r, http.StatusOK, "tokens", "API tokens", tokenPageData{
		Tokens:        tokenViews(tokens),
		Orgs:          orgViews(orgs),
		IsPreferences: r.URL.Path == "/server/preferences/tokens",
	})
}

// securityData collects everything the security page shows.
func (h *Handler) securityData(r *http.Request, userID int64) (securityData, error) {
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

	return securityData{
		Email:            account.Email,
		EmailVerified:    account.EmailVerified,
		TwoFactorEnabled: enabled,
		Passkeys:         passkeys,
		Sessions:         sessions,
		Tokens:           tokenViews(tokens),
		Orgs:             orgViews(orgs),
	}, nil
}

// webChangePassword replaces the caller's password.
func (h *Handler) webChangePassword(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", "Security", messageData{}, err)
		return
	}

	err := h.svc.ChangePassword(r.Context(), c.UserID,
		r.PostFormValue("current_password"), r.PostFormValue("new_password"))
	if err != nil {
		data, loadErr := h.securityData(r, c.UserID)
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

// webTwoFactorStart begins an enrollment and shows the seed once.
func (h *Handler) webTwoFactorStart(w http.ResponseWriter, r *http.Request) {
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
	if err := h.svc.AcknowledgeTwoFactor(r.Context(), c.UserID, r.PostFormValue("acknowledgement_id")); err != nil {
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
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", "Security", messageData{}, err)
		return
	}
	if err := h.svc.DisableTwoFactor(r.Context(), c.UserID, r.PostFormValue("password")); err != nil {
		data, loadErr := h.securityData(r, c.UserID)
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
		data, loadErr := h.securityData(r, c.UserID)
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
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "session_id")
	if !ok {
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

	h.render(w, r, http.StatusOK, "secret", "API token", secretData{
		Secret:   issued.Secret,
		LinkURL:  "/users/tokens",
		LinkText: "Back to tokens",
	})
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
	h.render(w, r, http.StatusOK, "secret", "API token", secretData{
		Secret: issued.Secret, LinkURL: "/users/tokens", LinkText: "Back to tokens",
	})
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
	if h.trackingOverlayRequest(r) && strings.HasPrefix(profile.AvatarURL, "https://www.gravatar.com/") {
		profile.AvatarURL = "/static/icons/icon-128.png"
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
	if err != nil {
		h.renderErr(w, r, "message", "Organizations", messageData{}, err)
		return
	}

	mode := h.svc.CreationMode()
	h.render(w, r, http.StatusOK, "orgs", "Organizations", orgsData{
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
	data, err := h.orgPageData(r, c, access)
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
func (h *Handler) orgPageData(r *http.Request, c caller, access service.OrgAccess) (orgData, error) {
	data := orgData{
		Org:              newOrgView(access.Org),
		Role:             string(access.Role),
		CanManageMembers: access.Can(user.PermMembersManage),
		CanSettings:      access.Can(user.PermOrgSettings),
		CanManageZones:   access.Can(user.PermZonesManage),
	}

	members, err := h.svc.Members(r.Context(), access.Org.ID, c.UserID)
	if err != nil {
		return orgData{}, err
	}
	for _, m := range members {
		data.Members = append(data.Members, memberView{
			UserID:   m.UserID,
			Username: m.Username,
			Role:     m.Role,
			JoinedAt: m.CreatedAt,
		})
	}

	if data.CanManageMembers {
		invites, inviteErr := h.svc.ListInvites(r.Context(), access.Org.ID, c.UserID)
		if inviteErr != nil {
			return orgData{}, inviteErr
		}
		for _, inv := range invites {
			data.Invites = append(data.Invites, newInviteView(inv))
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
	h.render(w, r, http.StatusOK, "audit", "Audit log", auditData{
		Slug:    access.Org.Slug,
		Entries: entries,
	})
}

// webAddDomain claims a custom domain.
func (h *Handler) webAddDomain(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}

	domain, err := h.svc.AddDomain(r.Context(), access.Org.ID, c.UserID, service.AddDomainInput{
		Domain:  formValue(r, "domain"),
		Purpose: formValue(r, "purpose"),
	})
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/domains/"+strconv.FormatInt(domain.ID, 10))
}

// webDomainPage renders a domain's verification instructions and state.
func (h *Handler) webDomainPage(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "domain_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}

	domains, err := h.svc.ListDomains(r.Context(), access.Org.ID, c.UserID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	var found model.Domain
	for _, d := range domains {
		if d.ID == id {
			found = d
			break
		}
	}
	if found.ID == 0 {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}

	data := domainData{Slug: access.Org.Slug, Domain: newDomainView(found)}
	// The challenge value is fetched only while the domain is still
	// unverified, and only for a caller whose role carries the settings
	// permission the service checks.
	if found.VerificationStatus != model.VerificationVerified {
		if record, recErr := h.svc.VerificationInstructions(r.Context(), access.Org.ID, c.UserID, id); recErr == nil {
			data.Record = record
		}
	}
	h.render(w, r, http.StatusOK, "domain", found.Name, data)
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
	id, ok := pathID(r, "domain_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	err := h.svc.SetDomainPurpose(r.Context(), access.Org.ID, c.UserID, id, formValue(r, "purpose"))
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/domains/"+strconv.FormatInt(id, 10))
}

// webVerifyDomain checks a published record and activates the domain.
func (h *Handler) webVerifyDomain(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "domain_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	if _, err := h.svc.VerifyDomain(r.Context(), access.Org.ID, c.UserID, id); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/domains/"+strconv.FormatInt(id, 10))
}

// webRemoveDomain releases a custom domain.
func (h *Handler) webRemoveDomain(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "domain_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	if err := h.svc.RemoveDomain(r.Context(), access.Org.ID, c.UserID, id); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug)
}
