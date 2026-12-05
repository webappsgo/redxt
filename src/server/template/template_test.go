package template

import (
	htmltemplate "html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// pageNames are the documents a handler may ask for by name. The list is
// asserted rather than derived, so a page deleted or renamed out of the
// set fails here instead of at the first request for it.
var pageNames = []string{
	"about", "help", "login", "register", "twofactor", "forgot", "reset", "message",
	"account", "settings", "security", "publicsecurity", "secret", "orgs", "org",
	"domain", "zone", "audit", "profile", "orgprofile",
	"notifications", "adminnotifications",
	"adminsetup", "admindashboard", "adminprofile", "adminpreferences", "adminmaintenance", "adminlockedaccounts",
}

func TestRelativeTimeUsesTheActiveLocale(t *testing.T) {
	created := time.Now().Add(-3 * time.Minute)
	if got := RelativeTime("en", created); got != "3 minutes ago" {
		t.Fatalf("English relative time = %q", got)
	}
	if got := RelativeTime("fr", created); got != "Il y a 3 minutes" {
		t.Fatalf("French relative time = %q", got)
	}
	if got := RelativeTime("en", time.Now()); got != "Just now" {
		t.Fatalf("recent relative time = %q", got)
	}
}

func TestTrackingNoscriptFollowsToastRegionAndPrecedesFinalScript(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{
		Title: "Sign in", AppName: "redxt", Language: "en", CSRF: "tok", ShowNavDrawer: true,
		TrackingNoscript: htmltemplate.HTML(`<noscript id="tracking-pixel"></noscript>`),
		Data:             loginPayload{},
	}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "login", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	header := strings.Index(body, `<header class="site-header">`)
	main := strings.Index(body, `<main id="main-content"`)
	footer := strings.Index(body, `<footer class="site-footer">`)
	drawer := strings.Index(body, `id="nav-panel"`)
	toast := strings.Index(body, `id="toast-container"`)
	confirm := strings.Index(body, `id="confirm-dialog"`)
	pixel := strings.Index(body, `id="tracking-pixel"`)
	script := strings.LastIndex(body, `/static/js/app.js?v=`)
	if header < 0 || main <= header || footer <= main || drawer <= footer || toast <= drawer || confirm <= toast || pixel <= confirm || script <= pixel {
		t.Fatalf("base shell order is invalid: header=%d main=%d footer=%d drawer=%d toast=%d confirm=%d tracking=%d script=%d", header, main, footer, drawer, toast, confirm, pixel, script)
	}
	if strings.Index(body, `id="tracking-pixel"`) < strings.Index(body, "</head>") {
		t.Fatal("tracking pixel was emitted in the document head")
	}
}

// The payload types below mirror the shapes the handler package passes
// as Page.Data. They are restated here rather than imported because the
// handler imports this package, and reaching back the other way would
// close a cycle.
type loginPayload struct {
	RegistrationOpen bool
}

type accountUser struct {
	Username      string
	DisplayName   string
	Bio           string
	Location      string
	Website       string
	AvatarURL     string
	AvatarType    string
	Timezone      string
	Language      string
	Visibility    string
	OrgVisibility bool
}

type accountPayload struct {
	User accountUser
}

func TestNewParsesEveryPage(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, name := range []string{
		"partial/head", "partial/skip_links", "partial/banner_dock", "partial/toast", "partial/confirm_dialog",
		"partial/scripts", "public/header", "public/nav", "public/footer",
		"public/actions_guest", "public/actions_user",
	} {
		if set.pages["home"].Lookup(name) == nil {
			t.Errorf("shared template partial %q is not defined", name)
		}
	}

	for _, name := range pageNames {
		if !set.Has(name) {
			t.Errorf("page %q is not defined", name)
		}
	}
	for _, dir := range []string{"page", "auth", "user", "org", "admin"} {
		files, err := templateFiles.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s templates: %v", dir, err)
		}
		for _, file := range files {
			if file.IsDir() || !strings.HasSuffix(file.Name(), ".tmpl") {
				continue
			}
			name := strings.TrimSuffix(file.Name(), ".tmpl")
			if !set.Has(name) {
				t.Errorf("template %s/%s is not registered under %q", dir, file.Name(), name)
			}
		}
	}
}

func TestHas(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tests := []struct {
		name string
		set  *Set
		page string
		want bool
	}{
		{name: "defined page", set: set, page: "login", want: true},
		{name: "undefined page", set: set, page: "nonexistent"},
		{name: "empty name", set: set, page: ""},
		// A nil Set answers false rather than panicking, so a handler that
		// checks before rendering degrades into a 404 instead of taking
		// the process down with it.
		{name: "nil set", set: nil, page: "login"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.set.Has(tc.page); got != tc.want {
				t.Fatalf("Has(%q) = %v, want %v", tc.page, got, tc.want)
			}
		})
	}
}

func TestRenderWritesTheRequestedStatusAndType(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	rec := httptest.NewRecorder()
	page := Page{
		Title:    "Sign in",
		AppName:  "redxt",
		Language: "en",
		Base:     "/server",
		CSRF:     "tok",
		Data:     loginPayload{RegistrationOpen: true},
	}

	if err = set.Render(rec, http.StatusOK, "login", page); err != nil {
		t.Fatalf("Render: %v", err)
	}

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/html; charset=utf-8", got)
	}

	body := rec.Body.String()
	if body == "" {
		t.Fatal("rendered an empty body")
	}
	// The form must carry the token, or every submission from this page
	// would be rejected by the double-submit check.
	if !strings.Contains(body, "tok") {
		t.Error("body omits the CSRF token")
	}
	if !strings.Contains(body, "Sign in") {
		t.Error("body omits the page title")
	}
	if strings.Count(body, `<main id="main-content" class="site-main"`) != 1 {
		t.Error("public page must render exactly one site-main landmark")
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "<script ") && !strings.Contains(body, "/static/js/app.js?v=") {
		t.Error("body contains inline or non-PWA JavaScript")
	}
}

func TestRenderCarriesAnErrorStatus(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	rec := httptest.NewRecorder()
	page := Page{
		Title:    "Sign in",
		Language: "en",
		Error:    "Those details did not match.",
		Data:     loginPayload{},
	}

	if err = set.Render(rec, http.StatusUnauthorized, "login", page); err != nil {
		t.Fatalf("Render: %v", err)
	}

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if !strings.Contains(rec.Body.String(), "Those details did not match.") {
		t.Error("body omits the error message")
	}
}

func TestPublicHeaderNavigationAndThemeControls(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{
		Title: "About", AppName: "redxt", Language: "en", RequestPath: "/server/about",
		CSRF: "token", Theme: "dark", NextTheme: "light", ShowNavDrawer: true,
		MultiUserEnabled: true,
		NavItems: []NavItem{
			{Key: "nav.home", Path: "/"},
			{Key: "auth.login", Path: "/server/auth/login", Current: true},
		},
		Data: struct {
			Tagline, Description, Version string
			Features                      []string
			Links                         []struct{ URL, Title string }
		}{},
	}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "about", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`class="site-brand"`, `class="nav-links" id="navigation"`,
		`href="/server/auth/login" aria-current="page"`,
		`id="nav-toggle" class="nav-checkbox"`, `class="nav-panel" id="nav-panel"`,
		`class="nav-overlay"`, `class="site-header-actions"`,
		`class="theme-toggle-form" method="post" action="/server/preferences"`,
		`name="csrf_token" value="token"`, `name="theme" value="light"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered header does not contain %q", want)
		}
	}
	checkboxAt := strings.Index(body, `id="nav-toggle"`)
	headerAt := strings.Index(body, `<header class="site-header">`)
	footerEnd := strings.Index(body, `</footer>`)
	panelAt := strings.Index(body, `<nav class="nav-panel"`)
	if checkboxAt < 0 || headerAt <= checkboxAt || footerEnd < 0 || panelAt <= footerEnd {
		t.Errorf("drawer controls must be body siblings around the shared shell: checkbox=%d header=%d footer=%d panel=%d", checkboxAt, headerAt, footerEnd, panelAt)
	}
	if strings.Contains(body, `name="redirect"`) {
		t.Error("theme form contains the forbidden redirect field")
	}
	if strings.Count(body, `name="theme"`) != 1 || strings.Count(body, `name="csrf_token"`) != 1 {
		t.Error("guest theme form must contain exactly its csrf_token and theme fields")
	}
}

func TestPreferencesPageOmitsHeaderThemeForm(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{Title: "About", AppName: "redxt", Language: "en", RequestPath: "/server/preferences", Data: struct {
		Tagline, Description, Version string
		Features                      []string
		Links                         []struct{ URL, Title string }
	}{}}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "about", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if strings.Contains(rec.Body.String(), "theme-toggle-form") || strings.Contains(rec.Body.String(), "class=\"theme-button\"") {
		t.Fatal("preferences page header must omit the theme form")
	}
}

func TestRenderRefusesAnUndefinedPage(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	rec := httptest.NewRecorder()
	if err = set.Render(rec, http.StatusOK, "nonexistent", Page{}); err == nil {
		t.Fatal("Render accepted an undefined page")
	}

	// Nothing may reach the wire when the render fails. Had a status been
	// written first, the caller could no longer answer with a 500 and the
	// visitor would receive an empty 200 instead.
	if rec.Body.Len() != 0 {
		t.Errorf("wrote %d bytes for a failed render, want 0", rec.Body.Len())
	}
	if rec.Header().Get("Content-Type") != "" {
		t.Error("set a Content-Type for a failed render")
	}
}

func TestRenderEscapesUntrustedText(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const payload = `<script>alert(1)</script>`

	rec := httptest.NewRecorder()
	page := Page{
		Title:    "Profile",
		Language: "en",
		// A display name and a username are whatever the account owner
		// typed, so both are untrusted input on their way to a browser.
		Viewer: &Viewer{ID: 1, Username: payload, DisplayName: payload},
		Data: accountPayload{User: accountUser{
			Username:    payload,
			DisplayName: payload,
			Bio:         payload,
			Location:    payload,
			Website:     payload,
		}},
	}

	if err = set.Render(rec, http.StatusOK, "account", page); err != nil {
		t.Fatalf("Render: %v", err)
	}

	if strings.Contains(rec.Body.String(), payload) {
		t.Fatal("account-owned text was rendered as live markup")
	}
}

func TestBufferWriterAccumulates(t *testing.T) {
	b := &bufferWriter{}

	for _, part := range []string{"one", "", "two"} {
		n, err := b.Write([]byte(part))
		if err != nil {
			t.Fatalf("Write(%q): %v", part, err)
		}
		if n != len(part) {
			t.Fatalf("Write(%q) = %d, want %d", part, n, len(part))
		}
	}

	if got := string(b.bytes); got != "onetwo" {
		t.Fatalf("buffer = %q, want %q", got, "onetwo")
	}
}
