package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	htmltemplate "html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/markdown"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/securitypolicy"
	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/template"
	"github.com/webappsgo/redxt/src/urlvars"
)

// SecurityThanksEntry is the public, contact-free record shown on the
// coordinated-disclosure acknowledgments page.
type SecurityThanksEntry struct {
	Credit   string    `json:"credit"`
	Date     time.Time `json:"-"`
	DateText string    `json:"date"`
	Severity string    `json:"severity"`
}

// SecurityReportInput is the encrypted-write request passed to server.db.
type SecurityReportInput struct {
	TrackingID        string
	StatusToken       string
	IDWindow          int64
	Severity          string
	Component         string
	Body              string
	Contact           string
	CreditPreference  string
	CreditName        string
	CVERequested      bool
	TokenHash         string
	SecurityRecipient string
	StatusURL         string
	Language          string
}

// SecurityStatus holds the only report fields the researcher may see.
type SecurityStatus struct {
	Status         string
	Comment        string
	DisclosureDate string
}

// NewPublicSecurityHandler constructs the public disclosure pages without
// requiring the Regular User subsystem to be enabled.
func NewPublicSecurityHandler(cfg *config.Config, pages *template.Set, securityID func(context.Context, string, time.Time) (string, int64, bool, error), thanks func(context.Context) ([]SecurityThanksEntry, error), origin func(*http.Request) (string, string)) *Handler {
	publicURLs := urlvars.New(urlvars.Options{
		Listen: cfg.Server.Listen, Port: cfg.Server.Port, PublicOrigin: cfg.Server.PublicOrigin,
		HTTPSServing: cfg.HTTPSPort() > 0, HTTPSPort: cfg.HTTPSPort(), BaseURL: cfg.Server.BaseURL,
		TrustedProxies: cfg.Server.TrustedProxies, OnionAddress: cfg.Server.Tor.OnionAddress,
		Mode: mode.Mode(cfg.Server.Mode), ProjectName: paths.ProjectName(),
		SkipPublicIPDetection: origin != nil,
	})
	return &Handler{config: cfg, templates: pages, publicURLs: publicURLs, securityID: securityID, securityThanks: thanks, resolveOrigin: origin, contactNonces: make(map[string]time.Time), contactRates: make(map[string][]time.Time), contactStrikes: make(map[string][]time.Time), contactBans: make(map[string]time.Time), contactDuplicates: make(map[string]time.Time)}
}

// SetWellKnownDataDir sets the storage root for approved file-backed public documents.
func (h *Handler) SetWellKnownDataDir(dataDir string) {
	h.dataDir = dataDir
}

// WellKnownSource reports whether a public document is generated, config-backed, or overridden in the data directory.
func (h *Handler) WellKnownSource(r *http.Request, name string) string {
	switch name {
	case "security.txt":
		if _, ok, _ := h.securityTextOverride(r); ok {
			return "data-dir override"
		}
	case "pgp-key.asc":
		return "config-backed"
	}
	return "generated"
}

// SetContactProviders installs the storage and signing operations needed by
// the public contact and vulnerability-report flow.
func (h *Handler) SetContactProviders(submit func(context.Context, SecurityReportInput) (string, bool, bool, error), status func(context.Context, string, string, bool) (SecurityStatus, error), mac func(context.Context, string, string) (string, bool, error), issue func(context.Context) (string, string, error), verify func(context.Context, string, string) (bool, error), deliver func(context.Context, string, string, string, string, string) error, invalid func(context.Context, string, string, string) error, event func(context.Context, string, map[string]any) error, clientIP func(*http.Request) string) {
	h.securitySubmit, h.securityStatus, h.contactMAC = submit, status, mac
	h.captchaIssue, h.captchaVerify = issue, verify
	h.contactDeliver, h.securityIDInvalid = deliver, invalid
	h.securityEvent = event
	if clientIP != nil {
		h.clientIP = clientIP
	}
}

// SetPGPProvider installs the active public-key reader for the public key
// download and disclosure metadata.
func (h *Handler) SetPGPProvider(provider func(context.Context) (string, string, error)) {
	h.securityPGP = provider
}

type publicSecurityPage struct {
	Contacts       []securityContact
	Expires        string
	PGPURL         string
	PGPAvailable   bool
	Fingerprint    string
	ContactEnabled bool
	Policy         string
	PolicyHTML     htmltemplate.HTML
	Thanks         []SecurityThanksEntry
	ReportURL      string
}

type securityContact struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type securityOverviewResponse struct {
	Contacts  []securityContact `json:"contacts"`
	Expires   string            `json:"expires"`
	PGP       publicPGP         `json:"pgp"`
	PolicyURL string            `json:"policy_url"`
	ThanksURL string            `json:"thanks_url"`
	ReportURL string            `json:"report_url,omitempty"`
}

type publicPGP struct {
	Available   bool    `json:"available"`
	URL         *string `json:"url"`
	Fingerprint *string `json:"fingerprint"`
}

// SecurityWeb serves the RFC 9116 public text file and disclosure pages.
func (h *Handler) SecurityWeb() http.Handler {
	mux := h.routeRegistry.Fork(http.NewServeMux(), h.ExternalAuthProviderCondition, "page")
	mux.HandleFunc("GET /.well-known/security.txt", h.wellKnownSecurity)
	mux.HandleFunc("GET /.well-known/pgp-key.asc", h.wellKnownPGP)
	mux.HandleFunc("GET /server/security", h.webSecurityOverview)
	mux.HandleFunc("GET /server/security/policy", h.webSecurityPolicy)
	mux.HandleFunc("GET /server/security/thanks", h.webSecurityThanks)
	mux.HandleFunc("GET /server/security/report-received", h.webSecurityReportReceived)
	mux.HandleFunc("GET /server/security/report/{tracking_id}", h.webSecurityReportStatus)
	mux.HandleFunc("GET /server/contact", h.webContact)
	mux.HandleFunc("POST /server/contact", h.webContactPost)
	return mux
}

// SecurityAPI serves the public JSON mirrors independently of Regular Users.
func (h *Handler) SecurityAPI() http.Handler {
	mux := h.routeRegistry.Fork(http.NewServeMux(), h.ExternalAuthProviderCondition, "api")
	base := h.config.APIBasePath()
	for _, declaration := range apiRoutes() {
		operation := declaration.op
		if !strings.HasPrefix(operation.Path, "/server/security") && operation.Path != "/server/contact" {
			continue
		}
		registeredOperation := operation
		if err := mux.Add(redxtserver.Route{
			Method: operation.Method, Kind: "api", Path: operation.FullPath(base), OperationID: operation.ID,
			Summary: operation.Summary, Listed: operation.Tag != "admin" && !operation.Internal,
			Internal: operation.Internal, MountedWhen: operation.MountedWhen, Class: operation.Class,
			Operation: &registeredOperation, Handler: h.routeHandler(operation.Class, declaration.handler(h)),
		}); err != nil {
			panic(err)
		}
	}
	return h.negotiateAPI(mux, mux)
}

func (h *Handler) publicSecurityData(r *http.Request) (publicSecurityPage, error) {
	if h.securityID == nil {
		return publicSecurityPage{}, fmt.Errorf("security identifier provider is unavailable")
	}
	id, _, _, err := h.securityID(r.Context(), "", time.Now().UTC())
	if err != nil {
		return publicSecurityPage{}, err
	}
	origin := ""
	if h.resolveOrigin != nil {
		_, origin = h.resolveOrigin(r)
	}
	if origin == "" {
		return publicSecurityPage{}, fmt.Errorf("request origin is unavailable")
	}
	base := strings.TrimSuffix(h.config.Server.BaseURL, "/")
	formURL := origin + base + "/server/contact?security_id=" + id
	hostname := requestHost(origin)
	torRequest := strings.HasSuffix(strings.ToLower(hostname), ".onion")
	i2pRequest := isI2POrigin(origin)
	contacts := []securityContact{}
	if !torRequest && strings.TrimSpace(h.config.Web.Security.ReportURL) != "" {
		contacts = append(contacts, securityContact{Type: "github", Value: h.config.Web.Security.ReportURL})
	}
	if h.config.Server.Pages.Contact.Enabled {
		contacts = append(contacts, securityContact{Type: "contact_form", Value: formURL})
	}
	email := strings.TrimSpace(h.config.Server.Contact.Security.Email)
	if torRequest {
		email = strings.TrimSpace(h.config.Server.Tor.ContactEmail)
	} else if i2pRequest {
		email = ""
	} else if parsed, parseErr := url.Parse(origin); parseErr == nil {
		email = strings.ReplaceAll(email, "{fqdn}", parsed.Hostname())
	}
	if email != "" {
		contacts = append(contacts, securityContact{Type: "email", Value: "mailto:" + email})
	}
	expires := time.Now().UTC().AddDate(1, 0, 0)
	if configured := strings.TrimSpace(h.config.Web.Security.Expires); configured != "" && configured != "{1year}" {
		if parsed, parseErr := time.Parse(time.RFC3339, configured); parseErr == nil && parsed.After(time.Now().UTC()) {
			expires = parsed
		}
	}
	policy := strings.TrimSpace(h.config.Web.Security.Policy)
	if policy == "" {
		policy = securitypolicy.Default(h.config.Server.ApplicationName, requestHost(origin))
		if h.overlayAddresses != nil {
			onion, i2p := h.overlayAddresses()
			if onion != "" {
				policy += "\nPublished Tor address: " + onion + "."
			}
			if i2p != "" {
				policy += "\nPublished I2P address: " + i2p + "."
			}
		}
	} else {
		policy = securitypolicy.Resolve(policy, h.config.Server.ApplicationName, requestHost(origin))
	}
	policyHTML := markdown.Render(policy, 1)
	publicKey, fingerprint := "", ""
	if h.securityPGP != nil {
		publicKey, fingerprint, err = h.securityPGP(r.Context())
		if err != nil {
			return publicSecurityPage{}, err
		}
	}
	return publicSecurityPage{
		Contacts: contacts, Expires: expires.UTC().Format(time.RFC3339), PGPURL: origin + base + "/.well-known/pgp-key.asc", PGPAvailable: publicKey != "", Fingerprint: fingerprint,
		ContactEnabled: h.config.Server.Pages.Contact.Enabled,
		Policy:         policy, PolicyHTML: policyHTML,
		ReportURL: origin + base + "/server/contact",
	}, nil
}

func (h *Handler) logInvalidSecurityID(r *http.Request, supplied string) {
	if h.securityIDInvalid == nil {
		return
	}
	digest := sha256.Sum256([]byte(supplied))
	ip := ""
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	_ = h.securityIDInvalid(r.Context(), ip, r.UserAgent(), hex.EncodeToString(digest[:])[:8])
}

func requestHost(origin string) string {
	parsed, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func isI2POrigin(origin string) bool {
	host := strings.ToLower(strings.TrimSuffix(requestHost(origin), "."))
	return strings.HasSuffix(host, ".b32.i2p")
}

func (h *Handler) wellKnownSecurity(w http.ResponseWriter, r *http.Request) {
	if body, ok, err := h.securityTextOverride(r); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	} else if ok {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
		return
	}
	data, err := h.publicSecurityData(r)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	body := strings.Builder{}
	for _, contact := range data.Contacts {
		fmt.Fprintf(&body, "Contact: %s\n", contact.Value)
	}
	if data.PGPAvailable {
		fmt.Fprintf(&body, "# PGP fingerprint: %s\n", data.Fingerprint)
		fmt.Fprintf(&body, "Encryption: %s\n", h.absoluteURL(r, "/.well-known/pgp-key.asc"))
	}
	fmt.Fprintf(&body, "Policy: %s\nExpires: %s\n", h.absoluteURL(r, "/server/security/policy"), data.Expires)
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body.String())
	}
}

func (h *Handler) wellKnownPGP(w http.ResponseWriter, r *http.Request) {
	if h.securityPGP == nil {
		http.NotFound(w, r)
		return
	}
	public, _, err := h.securityPGP(r.Context())
	if err != nil || public == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Length", strconv.Itoa(len(public)))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, public)
}

func (h *Handler) securityTextOverride(r *http.Request) ([]byte, bool, error) {
	if h.dataDir == "" || r == nil {
		return nil, false, nil
	}
	proto, hostname, _ := h.publicURLs.URLVars(r)
	_ = proto
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if strings.HasSuffix(hostname, ".onion") || strings.HasSuffix(hostname, ".b32.i2p") {
		return nil, false, nil
	}
	filename := filepath.Join(h.dataDir, "web", ".well-known", "security.txt")
	body, err := os.ReadFile(filename)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if len(body) > 64<<10 {
		return nil, false, fmt.Errorf("security.txt operator file exceeds 64 KiB")
	}
	return body, true, nil
}

func (h *Handler) webSecurityOverview(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiSecurityOverview(w, r)
		return
	}
	data, err := h.publicSecurityData(r)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "publicsecurity", i18n.Translate(lang, "public.security.title"), data)
}

func (h *Handler) webSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiSecurityPolicy(w, r)
		return
	}
	data, err := h.publicSecurityData(r)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "securitypolicy", i18n.Translate(lang, "public.security.policy_title"), data)
}

func (h *Handler) webSecurityThanks(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiSecurityThanks(w, r)
		return
	}
	entries, err := h.loadSecurityThanks(r)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	lang := h.requestLanguage(w, r)
	zone := h.serverDisplayZone(r)
	for i := range entries {
		if !entries[i].Date.IsZero() {
			entries[i].DateText = commonformat.FormatDateWithPreferences(entries[i].Date.In(zone), lang, "auto")
		}
	}
	h.render(w, r, http.StatusOK, "securitythanks", i18n.Translate(lang, "public.security.thanks_title"), publicSecurityPage{Thanks: entries})
}

func (h *Handler) apiSecurityOverview(w http.ResponseWriter, r *http.Request) {
	data, err := h.publicSecurityData(r)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	pgp := publicPGP{Available: data.PGPAvailable}
	if data.PGPAvailable {
		keyURL, fingerprint := data.PGPURL, data.Fingerprint
		pgp.URL, pgp.Fingerprint = &keyURL, &fingerprint
	}
	response := securityOverviewResponse{
		Contacts: data.Contacts, Expires: data.Expires, PGP: pgp,
		PolicyURL: h.absoluteURL(r, "/server/security/policy"),
		ThanksURL: h.absoluteURL(r, "/server/security/thanks"),
	}
	if h.config.Server.Pages.Contact.Enabled {
		response.ReportURL = data.ReportURL
	}
	_ = apierror.SendOK(w, response)
}

func (h *Handler) apiSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	data, err := h.publicSecurityData(r)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, map[string]string{"policy": data.Policy})
}

func (h *Handler) apiSecurityThanks(w http.ResponseWriter, r *http.Request) {
	entries, err := h.loadSecurityThanks(r)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"entries": entries})
}

func (h *Handler) loadSecurityThanks(r *http.Request) ([]SecurityThanksEntry, error) {
	if h.securityThanks == nil {
		return []SecurityThanksEntry{}, nil
	}
	entries, err := h.securityThanks(r.Context())
	if err != nil {
		return nil, err
	}
	for i := range entries {
		if !entries[i].Date.IsZero() {
			entries[i].DateText = entries[i].Date.UTC().Format("2006-01-02")
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Date.After(entries[j].Date) })
	return entries, nil
}

func (h *Handler) absoluteURL(r *http.Request, path string) string {
	if h.resolveOrigin == nil {
		return path
	}
	_, origin := h.resolveOrigin(r)
	return origin + strings.TrimSuffix(h.config.Server.BaseURL, "/") + path
}
