// Package template renders the server-side pages for AI.md PART 34
// (Multi-User), PART 35 (Organizations), and PART 36 (Custom Domains).
//
// Every page is a plain HTML document with forms that submit to the same
// routes the REST surface serves, so the whole feature set works with
// JavaScript disabled. The shared external PWA script adds only optional
// installation, offline, and update enhancements to that server flow.
package template

import (
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"sort"
	"strings"
	"time"

	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/servertiming"
)

//go:embed layout/*.tmpl page/*.tmpl partial/*.tmpl partial/public/*.tmpl partial/account/*.tmpl partial/admin/*.tmpl
//go:embed auth/*.tmpl user/*.tmpl org/*.tmpl admin/*.tmpl component/*.tmpl
var templateFiles embed.FS

// Viewer is the signed-in account a page renders navigation for. A nil
// Viewer renders the signed-out navigation instead.
type Viewer struct {
	ID          int64
	Username    string
	DisplayName string
}

// NavItem is one server-rendered application section link.
type NavItem struct {
	Key     string
	Path    string
	Current bool
}

// NotificationItem is one owner-scoped notification rendered in the
// header dropdown or the full notification center.
type NotificationItem struct {
	ID            string
	Type          string
	Title         string
	Message       string
	Link          string
	Read          bool
	CreatedAtISO  string
	CreatedAtText string
	MarkReadURL   string
}

// NotificationCenter is the server-built notification data for the
// currently authenticated account. URLs are scoped by the caller.
type NotificationCenter struct {
	Enabled      bool
	ConfirmClear bool
	UnreadCount  int
	Items        []NotificationItem
	ListURL      string
	ReadAllURL   string
	ClearURL     string
	WSURL        string
	CSRF         string
}

// AnnouncementView is the sanitized banner data for one active site notice.
type AnnouncementView struct {
	ID          string
	Type        string
	Title       string
	Message     string
	Dismissible bool
}

// AdminServerStatus carries the health presentation shown in the admin footer.
type AdminServerStatus struct {
	Healthy    bool
	Degraded   bool
	StatusText string
}

// Page is the data every template receives.
type Page struct {
	// Title names the document.
	Title        string
	ServerStatus AdminServerStatus
	// BuildStamp is the running version and commit used for static assets.
	BuildStamp          string
	FooterVersion       string
	FooterBuildDateTime string
	OnionAddress        string
	I2PAddress          string
	TorEnabled          bool
	TorRunning          bool
	TorExpose           bool
	I2PEnabled          bool
	I2PRunning          bool
	I2PExpose           bool
	// AppName is the configured application name, shown in the header.
	AppName             string
	BrandTitle          string
	BrandLogoURL        string
	BrandLogoMobileURL  string
	BrandLogoDesktopURL string
	FaviconURL          string
	FaviconAppleURL     string
	FaviconVariants     []FaviconVariantView
	DocumentTitle       string
	MetaDescription     string
	SEOKeywords         string
	SEOAuthor           string
	CanonicalURL        string
	RobotsDirective     string
	OGImageURL          string
	OpenGraphEnabled    bool
	OpenGraphType       string
	OpenGraphSite       string
	TwitterEnabled      bool
	TwitterCard         string
	TwitterHandle       string
	TwitterCreator      string
	ExtraMetaTags       []MetaTagView
	VerificationTags    []MetaTagView
	MetaRefreshSeconds  int
	// Language is the document language attribute, an i18n.Supported()
	// code. Direction() derives dir="ltr"/"rtl" from it.
	Language string
	// LanguageName is the active locale's native display name.
	LanguageName string
	// LanguageExplicit indicates that the visitor selected a locale cookie.
	LanguageExplicit bool
	// Languages is the supported locale registry used by the preferences form.
	Languages []i18n.Language
	// Base is the web path prefix the page's links are built from.
	Base string
	// APIBase is the versioned REST prefix for downloadable API resources.
	APIBase string
	// CSRF is the double-submit token embedded in every form.
	CSRF string
	// Viewer is the signed-in account, or nil when anonymous.
	Viewer             *Viewer
	NavItems           []NavItem
	ShowNavDrawer      bool
	Homepage           bool
	MultiUserEnabled   bool
	RegistrationOpen   bool
	NotificationCenter NotificationCenter
	Announcements      []AnnouncementView
	// Notice is a neutral message shown above the content.
	Notice string
	// Error is a failure message shown above the content.
	Error string
	// ConsentBanner is true until the visitor stores a cookie choice.
	ConsentBanner             bool
	ShowConsentPreferences    bool
	ConsentPreferencesEnabled bool
	ConsentAnalyticsEnabled   bool
	ConsentPreferences        bool
	ConsentAnalytics          bool
	IsPreferencesPage         bool
	// TrackingHead contains consent-gated external provider tags.
	TrackingHead template.HTML
	// TrackingNoscript contains the optional Simple Analytics body pixel.
	TrackingNoscript template.HTML
	// ConsentMessage is the configured consent notice.
	ConsentMessage         string
	ConsentPolicyText      string
	ConsentAcceptText      string
	ConsentDeclineText     string
	ConsentPreferencesText string
	// ConsentPolicyURL links to the configured cookie policy, when set.
	ConsentPolicyURL     string
	GlobalPrivacyControl bool
	PrivacySignal        string
	ConsentRequired      bool
	// Data is the page's own payload.
	Data any
	// Admin marks a server-admin page so it uses the isolated admin shell.
	Admin bool
	// Maintenance selects the minimal recovery stylesheet and no-index policy.
	Maintenance bool
	// Theme is the server-rendered theme preference: dark, light, or auto.
	Theme string
	// OfflineVariant partitions an eligible public page by its rendering preferences.
	OfflineVariant string
	// AdminFontSize is the signed-in admin's persisted display size.
	AdminFontSize string
	// AdminReduceMotion records the admin's reduced-motion preference.
	AdminReduceMotion bool
	// AdminDateFormat and AdminTimeFormat carry per-admin display choices.
	AdminDateFormat string
	AdminTimeFormat string
	// NextTheme is the next server-computed choice for the no-JS theme toggle.
	NextTheme string
	// ToastDuration and ToastWarningDuration configure toast countdowns in seconds.
	ToastDuration        string
	ToastWarningDuration string
	ToastPosition        string
	ToastRuntimeURL      string
	// AdminSection identifies the current admin navigation item.
	AdminSection    string
	AdminBreadcrumb []AdminBreadcrumbItem
	// AdminName is the current Server Admin username; empty for setup pages.
	AdminName string
	// RequestPath is the local path used to return after a form action.
	RequestPath string
	// OperatorContent contains rendered, sanitized branding fragments.
	OperatorContent        map[string]template.HTML
	OperatorContentPresent map[string]bool
}

// AdminBreadcrumbItem is one translated label in the admin route trail.
type AdminBreadcrumbItem struct {
	Label   string
	URL     string
	Current bool
}

type FaviconVariantView struct {
	Size string
	URL  string
}

// MetaTagView is one validated meta name or property rendered by the shared head.
type MetaTagView struct {
	Name     string
	Property string
	Content  string
}

// Direction returns "rtl" for a right-to-left language (Arabic) and
// "ltr" otherwise, for the document's dir="" attribute per PART 31
// a11y requirements.
func (p Page) Direction() string {
	return i18n.Direction(p.Language)
}

// SignedIn reports whether the page belongs to an authenticated user.
func (p Page) SignedIn() bool {
	return p.Viewer != nil
}

// RelativeTime formats a notification timestamp in the page's active locale.
func RelativeTime(lang string, created time.Time) string {
	elapsed := time.Since(created)
	switch {
	case elapsed < time.Minute:
		return i18n.Translate(lang, "notifications.just_now")
	case elapsed < time.Hour:
		return i18n.TranslateFormat(lang, "notifications.minutes_ago", map[string]string{"count": fmt.Sprint(int(elapsed / time.Minute))})
	case elapsed < 24*time.Hour:
		return i18n.TranslateFormat(lang, "notifications.hours_ago", map[string]string{"count": fmt.Sprint(int(elapsed / time.Hour))})
	case elapsed < 48*time.Hour:
		return i18n.Translate(lang, "notifications.yesterday")
	default:
		return commonformat.FormatDateWithPreferences(created, lang, "auto")
	}
}

// Set holds the parsed templates.
type Set struct {
	pages map[string]*template.Template
}

// New parses the built-in pages.
//
// Parsing happens once at startup rather than per request, so a template
// that will not parse is a startup failure the operator sees immediately
// instead of a 500 the first visitor discovers.
func New() (*Set, error) {
	pageDirs := []string{"page", "auth", "user", "org", "admin", "component"}
	pageFiles := make(map[string]string)
	for _, dir := range pageDirs {
		files, err := templateFiles.ReadDir(dir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, err
		}
		for _, file := range files {
			if file.IsDir() || !strings.HasSuffix(file.Name(), ".tmpl") {
				continue
			}
			name := strings.TrimSuffix(file.Name(), ".tmpl")
			if previous, exists := pageFiles[name]; exists {
				return nil, fmt.Errorf("duplicate page template %q in %s and %s", name, previous, dir)
			}
			pageFiles[name] = dir + "/" + file.Name()
		}
	}
	set := &Set{pages: make(map[string]*template.Template, len(pageFiles))}
	partialPatterns := []string{
		"partial/*.tmpl",
		"partial/public/*.tmpl",
		"partial/account/*.tmpl",
		"partial/admin/*.tmpl",
	}
	names := make([]string, 0, len(pageFiles))
	for name := range pageFiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		pagePath := pageFiles[name]
		patterns := []string{"layout/base.tmpl", "layout/" + layoutForPage(name) + ".tmpl"}
		patterns = append(patterns, partialPatterns...)
		patterns = append(patterns, pagePath)
		tpl, err := template.New("base").
			Funcs(i18n.FuncMap(i18n.DefaultLanguage)).
			Funcs(template.FuncMap{"asset": assetURL, "csrfField": csrfField, "operatorHTML": func(string) template.HTML { return "" }, "hasOperatorContent": func(string) bool { return false }}).
			ParseFS(templateFiles, patterns...)
		if err != nil {
			return nil, fmt.Errorf("parse page template %q: %w", name, err)
		}
		set.pages[name] = tpl
	}
	return set, nil
}

func layoutForPage(name string) string {
	if strings.HasPrefix(name, "admin") {
		return "admin"
	}
	switch name {
	case "account", "audit", "bindmigration", "notifications", "notificationsettings", "org", "orgprofile", "orgs", "profile", "secret", "security", "settings", "tokens", "useragents", "zone", "zonehistory", "zoneversion":
		return "account"
	default:
		return "public"
	}
}

// Has reports whether a page name is defined.
func (s *Set) Has(name string) bool {
	if s == nil {
		return false
	}
	_, ok := s.pages[name]
	return ok
}

// Render writes a page.
//
// The body is buffered before anything is written, so a template that
// fails halfway cannot leave a half-rendered page on the wire with a 200
// already committed to it.
func (s *Set) Render(w http.ResponseWriter, status int, name string, data Page) error {
	w.Header().Set("Cache-Control", "no-store")
	started := time.Now()
	if data.BuildStamp == "" {
		data.BuildStamp = version.AssetStamp()
	}
	buf := &bufferWriter{}
	tpl := s.pages[name]
	if tpl == nil {
		return fmt.Errorf("page template %q is not defined", name)
	}
	// Each route owns a parsed set, and Clone rebinds translations per
	// request so concurrent languages never race on a shared FuncMap.
	rendered, err := tpl.Clone()
	if err != nil {
		return err
	}
	rendered = rendered.Funcs(i18n.FuncMap(data.Language))
	rendered = rendered.Funcs(template.FuncMap{
		"operatorHTML":       func(name string) template.HTML { return data.OperatorContent[name] },
		"hasOperatorContent": func(name string) bool { return data.OperatorContentPresent[name] },
	})
	if err := rendered.ExecuteTemplate(buf, "base", data); err != nil {
		return err
	}
	servertiming.AddResponse(w, "render", time.Since(started))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, err = w.Write(buf.bytes)
	return err
}

// csrfField renders the one canonical first field for every frontend POST form.
func csrfField(value string) template.HTML {
	return template.HTML(`<input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(value) + `">`)
}

func assetURL(path string) string {
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	return path + separator + "v=" + version.AssetStamp()
}

// bufferWriter collects a rendered page in memory.
type bufferWriter struct {
	bytes []byte
}

// Write appends to the buffer and never fails.
func (b *bufferWriter) Write(p []byte) (int, error) {
	b.bytes = append(b.bytes, p...)
	return len(p), nil
}

// Ensure bufferWriter satisfies the writer the template engine wants.
var _ io.Writer = (*bufferWriter)(nil)
