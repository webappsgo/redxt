package template

import (
	htmltemplate "html/template"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSecuritySubpagesUseTheSharedBreadcrumbLandmark(t *testing.T) {
	for _, name := range []string{
		"contactchooser", "contactform", "contactreceived", "contactreview",
		"securitycontact", "securitycontactthanks", "securityreview",
	} {
		t.Run(name, func(t *testing.T) {
			body, err := fs.ReadFile(templateFiles, "page/"+name+".tmpl")
			if err != nil {
				t.Fatalf("read embedded page template: %v", err)
			}
			if !strings.Contains(string(body), `<nav class="breadcrumb" aria-label="Breadcrumb">`) {
				t.Fatal("security subpage breadcrumb must use the shared accessible landmark name")
			}
		})
	}
}

// pageNames are the documents a handler may ask for by name. The list is
// asserted rather than derived, so a page deleted or renamed out of the
// set fails here instead of at the first request for it.
var pageNames = []string{
	"about", "help", "login", "register", "twofactor", "forgot", "reset", "passwordchange", "message",
	"account", "settings", "security", "publicsecurity", "secret", "orgs", "org",
	"userdomaindns", "orgdomaindns", "zone", "audit", "profile", "orgprofile",
	"notifications", "adminnotifications",
	"adminsetup", "admindashboard", "adminprofile", "adminpreferences", "adminnotificationpreferences", "adminmaintenance", "adminlockedaccounts", "adminagents", "adminagentdetail", "adminagentadd", "adminsecuritythanks", "adminsecurityreports", "adminsecurityreport", "adminsecuritypolicy", "adminsecuritykeypair", "adminsecurityencryption", "adminmfasecurity",
}

func TestAdminShellSkipLinksTargetTheirLandmarks(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{
		Title: "Security acknowledgments", AppName: "redxt", Language: "en",
		Base: "/server/administration", Admin: true, AdminName: "operator",
		Data: []struct{}{},
	}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "adminsecuritythanks", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `<a class="skip-link" href="#main-content">`) || !strings.Contains(body, `<a class="skip-link" href="#navigation">`) {
		t.Fatalf("admin skip links do not target the main and navigation landmarks: %s", body)
	}
	if strings.Contains(body, `href="#admin-main"`) || strings.Contains(body, `href="#admin-navigation"`) || !strings.Contains(body, `<nav id="navigation"`) {
		t.Fatalf("admin landmark IDs do not match their skip links: %s", body)
	}
}

func TestMaintenanceShellUsesReducedAdminChrome(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{
		Title: "Maintenance", AppName: "redxt", Language: "en",
		Admin: true, Maintenance: true,
		Data: map[string]any{
			"Reason": "database_connection", "Message": "Database connection failed",
			"Since":           map[string]string{"Display": "December 16, 2026", "RFC3339": "2026-12-16T12:00:00Z"},
			"AttemptsDisplay": "1", "SelfHealingEnabled": true,
			"MissingAdminContact": true,
			"LastAttempt":         map[string]string{}, "NextAttempt": map[string]string{},
		},
	}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusServiceUnavailable, "adminmaintenance", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("maintenance status = %d, want 503", rec.Code)
	}
	if strings.Count(body, `<a class="skip-link"`) != 1 || !strings.Contains(body, `<a class="skip-link" href="#main-content">`) {
		t.Fatalf("maintenance shell must expose only its working main-content skip link: %s", body)
	}
	for _, required := range []string{
		`<header class="admin-header">`, `class="admin-brand"`, `Maintenance`,
		`<main id="main-content" class="admin-main site-main"`, `<footer class="admin-footer">`,
		`<h1 class="page-title">`, `class="section-card"`,
		`The administrator contact email is not configured; maintenance email notices cannot be sent.`,
	} {
		if !strings.Contains(body, required) {
			t.Errorf("maintenance shell is missing %q", required)
		}
	}
	for _, forbidden := range []string{`id="navigation"`, `admin-navigation`, `<form`, `admin.js`, `logout`} {
		if strings.Contains(body, forbidden) {
			t.Errorf("maintenance shell contains forbidden session/navigation control %q", forbidden)
		}
	}
	page.Data.(map[string]any)["MissingAdminContact"] = false
	rec = httptest.NewRecorder()
	if err := set.Render(rec, http.StatusServiceUnavailable, "adminmaintenance", page); err != nil {
		t.Fatalf("Render configured-contact page: %v", err)
	}
	if strings.Contains(rec.Body.String(), "administrator contact email") {
		t.Fatal("maintenance shell exposed the missing-contact notice while contact email is configured")
	}
}

func TestCustomDomainDNSPagesRenderOwnershipAndRoutingInstructions(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, tc := range []struct {
		name string
		base string
		page string
	}{
		{name: "personal", base: "/users/domains/dns.example.test", page: "userdomaindns"},
		{name: "organization", base: "/orgs/example/domains/dns.example.test", page: "orgdomaindns"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := map[string]any{
				"Slug":   "example",
				"Domain": map[string]any{"Domain": "dns.example.test", "VerificationStatus": "pending"},
				"DNS": map[string]any{
					"Verification": map[string]string{"Name": "_verify.dns.example.test", "Type": "TXT", "Value": "verify-token"},
					"Routing":      map[string]any{"Target": "redxt.example.test", "TargetIPs": []string{"192.0.2.10"}, "Instructions": "Add a CNAME or address records."},
				},
			}
			rec := httptest.NewRecorder()
			page := Page{Title: "DNS configuration", AppName: "redxt", Language: "en", Base: tc.base, CSRF: "csrf-token", Data: data}
			if err := set.Render(rec, http.StatusOK, tc.page, page); err != nil {
				t.Fatalf("Render: %v", err)
			}
			body := rec.Body.String()
			for _, want := range []string{"_verify.dns.example.test", "verify-token", "redxt.example.test", "192.0.2.10", "Check DNS records", "csrf-token"} {
				if !strings.Contains(body, want) {
					t.Errorf("DNS page is missing %q", want)
				}
			}
		})
	}
}

func TestAdminAgentDetailDisplaysLocalizedTimeAndDuration(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{Title: "edge", AppName: "redxt", Language: "de", Base: "/server/administration", AdminName: "admin", Admin: true, CSRF: "csrf", RequestPath: "/server/administration/agents/edge", Data: map[string]any{
		"Agent":     map[string]any{"Name": "edge", "Status": "online", "Hostname": "edge.example.test", "OS": "linux", "Arch": "amd64", "Version": "1.2.3", "Tags": []string{"production"}, "IPAddress": "192.0.2.10"},
		"Connected": map[string]string{"Display": "05.01.2026 14:04:07 EST", "RFC3339": "2026-01-05T19:04:07Z"},
		"LastSeen":  map[string]string{"Display": "05.01.2026 14:05:07 EST", "RFC3339": "2026-01-05T19:05:07Z"},
		"Uptime":    "2 Stunden 5 Minuten", "Metrics": []any{},
	}}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "adminagentdetail", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{"2 Stunden 5 Minuten", "05.01.2026 14:04:07 EST", "datetime=\"2026-01-05T19:04:07Z\"", "Systeminformationen", "Verbindung"} {
		if !strings.Contains(body, want) {
			t.Errorf("German agent detail is missing %q", want)
		}
	}
	for _, unwanted := range []string{"173", "Uptime (seconds)", "2026-01-05 19:04:07 +0000 UTC"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("German agent detail contains raw value %q", unwanted)
		}
	}
}

func TestAdminProfileTokenUsesRequestLanguage(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{Title: "Profil", AppName: "redxt", Language: "de", Base: "/server/administration", AdminName: "admin", Admin: true, CSRF: "csrf", Data: map[string]any{
		"Username": "admin", "MinLength": 12, "CreatedToken": "", "ProfileToken": map[string]any{"Exists": true, "Prefix": "adm_1234", "Last4": "abcd", "ScopeLabel": "Globaler Zugriff"},
	}}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "adminprofile", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{"Kontosicherheit", "Profil-API-Token", "Aktives Token:", "Globaler Zugriff", "Authentifizierungscode oder Wiederherstellungsschlüssel", "Vorhandenes Token verwenden", "Vorhandenes Admin-Token", "Dieses Token verwenden"} {
		if !strings.Contains(body, want) {
			t.Errorf("German admin profile is missing %q", want)
		}
	}
	for _, unwanted := range []string{">Account security<", ">Profile API token<", "This token is shown once", ">Active token:<", ">Issue or regenerate profile token<", ">Use an existing token<", ">Existing admin token<", ">Use this token<"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("German admin profile contains English text %q", unwanted)
		}
	}
}

func TestAdminMFAProfileUsesRequestLanguage(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	status := struct {
		TOTPEnabled       bool
		PasskeyCount      int
		RecoveryKeysCount int
	}{TOTPEnabled: false, PasskeyCount: 1, RecoveryKeysCount: 4}
	page := Page{Title: "Kontosicherheit", AppName: "redxt", Language: "de", Base: "/server/administration", AdminName: "admin", Admin: true, CSRF: "csrf", Data: map[string]any{
		"Status": status,
		"Passkeys": []struct {
			Passkey       struct{ Name, PublicID string }
			CreatedAt     struct{ Display, RFC3339 string }
			LastUsedAt    struct{ Display, RFC3339 string }
			HasLastUsedAt bool
		}{{Passkey: struct{ Name, PublicID string }{Name: "Laptop", PublicID: "passkey-id"}, CreatedAt: struct{ Display, RFC3339 string }{Display: "03.02.2026", RFC3339: "2026-02-03T00:00:00Z"}}},
		"Secret": "JBSWY3DPEHPK3PXP", "QRImage": "/qr", "RecoveryKeys": []string{"abcd-1234"},
		"Pending": true, "AcknowledgementID": "ack-id",
	}}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "adminmfasecurity", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{"Kontosicherheit", "Zwei-Faktor-Authentifizierung", "Passkey registrieren", "Passkey-Name", "Wiederherstellungsschlüssel neu erstellen", "Authentifizierungs-App einrichten", "QR-Code zur Einrichtung der Authentifizierung", "Wiederherstellungsschlüssel sichern", "Ich habe meine Wiederherstellungsschlüssel gespeichert", "data-passkey-unsupported=\"Dieser Browser unterstützt keine Passkeys.\"", "data-registration-failed=\"Der Passkey konnte nicht registriert werden."} {
		if !strings.Contains(body, want) {
			t.Errorf("German admin MFA page is missing %q", want)
		}
	}
	for _, unwanted := range []string{">Account security<", ">Register passkey<", ">Regenerate recovery keys<", ">Save your recovery keys<", ">Continue<"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("German admin MFA page contains English text %q", unwanted)
		}
	}
}

func TestAdminSecurityKeypairUsesRequestLanguage(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	created := time.Date(2025, 2, 3, 4, 5, 6, 0, time.UTC)
	expires := time.Date(2027, 2, 3, 4, 5, 6, 0, time.UTC)
	for _, test := range []struct {
		name string
		data map[string]any
		want []string
	}{
		{name: "active", data: map[string]any{"Active": true, "Fingerprint": "ABCD1234", "CreatedAt": created, "ExpiresAt": expires, "ImportWarning": true}, want: []string{"Schlüsselpaar für Sicherheitsberichte", "Aktives Schlüsselpaar", "Fingerabdruck", "Öffentlichen Schlüssel herunterladen", "Schlüsselpaar rotieren", "ROTATE PGP KEY", "Privaten Schlüssel exportieren", "DELETE PGP KEY", "PGP-verschlüsselte Berichte", "Die Identität des importierten Schlüssels"}},
		{name: "not generated", data: map[string]any{"Active": false}, want: []string{"Es ist kein Schlüsselpaar", "Schlüsselpaar erzeugen", "Privaten Schlüssel importieren", "IMPORT PGP KEY"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			page := Page{Title: "Schlüsselpaar für Sicherheitsberichte", AppName: "redxt", Language: "de", Base: "/server/administration", Admin: true, CSRF: "csrf", Data: test.data}
			rec := httptest.NewRecorder()
			if err := set.Render(rec, http.StatusOK, "adminsecuritykeypair", page); err != nil {
				t.Fatalf("Render: %v", err)
			}
			body := rec.Body.String()
			for _, want := range test.want {
				if !strings.Contains(body, want) {
					t.Errorf("German keypair page is missing %q", want)
				}
			}
			for _, unwanted := range []string{">Active keypair<", ">Administrator password<", ">Import private key<", ">Generate keypair<"} {
				if strings.Contains(body, unwanted) {
					t.Errorf("German keypair page contains English text %q", unwanted)
				}
			}
		})
	}
}

func TestAdminSecurityPolicyUsesRequestLanguage(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{Title: "Richtlinie zur Offenlegung von Sicherheitslücken", AppName: "redxt", Language: "de", Base: "/server/administration", Admin: true, CSRF: "csrf", Data: map[string]string{"Policy": "# Richtlinie"}}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "adminsecuritypolicy", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{"Richtlinie zur Offenlegung von Sicherheitslücken", "Sicherheitsberichte", "Richtlinie", "Danksagungen", "Lassen Sie dieses Feld leer", "{app_name}", "{fqdn}", "Richtlinie als Markdown", "Richtlinie speichern", "Auf Standard zurücksetzen"} {
		if !strings.Contains(body, want) {
			t.Errorf("German security policy page is missing %q", want)
		}
	}
	for _, unwanted := range []string{">Reports<", ">Policy Markdown<", ">Save policy<", ">Reset to default<"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("German security policy page contains English text %q", unwanted)
		}
	}
}

func TestAdminSecurityReportDetailUsesRequestLanguage(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{Title: "Sicherheitsbericht", AppName: "redxt", Language: "de", Base: "/server/administration", Admin: true, CSRF: "csrf", Data: map[string]any{
		"TrackingID": "report-1", "Severity": "critical", "Component": "api", "Status": "triaged",
		"Body": "Report details", "Contact": "researcher@example.test", "CreditPreference": "anonymous",
		"CreditName": "", "Comment": "Needs review", "DisclosureDate": "2026-06-01", "CVERequested": true,
		"CreatedAt":        time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		"CreatedAtDisplay": "02.01.2026 04:04:05 CET", "CreatedAtRFC3339": "2026-01-02T03:04:05Z",
	}}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "adminsecurityreport", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{"Sicherheitsbericht report-1", "Kritisch", "In Prüfung", "Details des verschlüsselten Berichts", "Kontakt der meldenden Person", "Anonym", "CVE angefordert", "Kommentar der meldenden Person", "Voraussichtliches Offenlegungsdatum", "Änderung speichern"} {
		if !strings.Contains(body, want) {
			t.Errorf("German security report detail page is missing %q", want)
		}
	}
	if !strings.Contains(body, `<time datetime="2026-01-02T03:04:05Z">02.01.2026 04:04:05 CET</time>`) {
		t.Errorf("German security report timestamp is not localized with a machine-readable datetime: %s", body)
	}
	for _, unwanted := range []string{">Received<", ">Triaged<", ">Critical<", ">Save update<", ">Researcher comment<"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("German security report detail page contains English text %q", unwanted)
		}
	}
}

func TestAdminSecurityReportsUseRequestLanguage(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{Title: "Sicherheitsberichte", AppName: "redxt", Language: "de", Base: "/server/administration", Admin: true, Data: map[string]any{
		"Status": "received",
		"Reports": []struct {
			TrackingID       string
			Summary          string
			Severity         string
			Status           string
			CreatedAt        time.Time
			CreatedAtDisplay string
			CreatedAtRFC3339 string
		}{{TrackingID: "report-1", Summary: "Verschlüsselter Bericht", Severity: "critical", Status: "received", CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), CreatedAtDisplay: "02.01.2026 04:04:05 CET", CreatedAtRFC3339: "2026-01-02T03:04:05Z"}},
	}}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "adminsecurityreports", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{"Sicherheitsberichte", "Status", "Empfangen", "Filtern", "Verschlüsselt", "Kritisch", "Eingegangen"} {
		if !strings.Contains(body, want) {
			t.Errorf("German security reports page is missing %q", want)
		}
	}
	if !strings.Contains(body, `<time datetime="2026-01-02T03:04:05Z">02.01.2026 04:04:05 CET</time>`) {
		t.Errorf("German security reports timestamp is not localized with a machine-readable datetime: %s", body)
	}
	for _, unwanted := range []string{">Filter<", ">All<", ">No reports<", ">Tracking ID<"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("German security reports page contains English text %q", unwanted)
		}
	}
}

func TestAdminSecurityAcknowledgmentsUseRequestLanguage(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	data := []struct {
		TrackingID, Credit, Severity, DisclosedOn, DisclosedOnISO string
		Visible                                                   bool
		SortOrder                                                 int
	}{{TrackingID: "report-1", Credit: "Researcher", Severity: "high", DisclosedOn: "02.01.2025", DisclosedOnISO: "2025-01-02", Visible: true}}
	page := Page{Title: "Sicherheitsdanksagungen", AppName: "redxt", Language: "de", Base: "/server/administration", CSRF: "csrf", Admin: true, Data: data}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "adminsecuritythanks", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{"Display name"} {
		if strings.Contains(body, want) {
			t.Fatalf("German acknowledgments page contains English text %q", want)
		}
	}
	for _, want := range []string{"Sicherheitsdanksagungen", "Anzeigename", "Schweregrad", "Hoch", "Auf der öffentlichen Anerkennungsseite anzeigen"} {
		if !strings.Contains(body, want) {
			t.Errorf("German acknowledgments page is missing %q", want)
		}
	}
}

func TestRelativeTimeUsesTheActiveLocale(t *testing.T) {
	created := time.Now().Add(-3 * time.Minute)
	if got := RelativeTime("en", created); got != "3 minutes ago" {
		t.Fatalf("English relative time = %q", got)
	}
	if got := RelativeTime("fr", created); got != "Il y a 3 minutes" {
		t.Fatalf("French relative time = %q", got)
	}
	old := time.Date(2025, time.December, 4, 13, 5, 13, 0, time.UTC)
	if got, want := RelativeTime("de", old), "04.12.2025"; got != want {
		t.Errorf("German absolute notification date = %q, want %q", got, want)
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

func TestSubmitLoadingFallbackUsesResolvedLanguage(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{Title: "Sign in", AppName: "redxt", Language: "es", Data: loginPayload{}}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "login", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(rec.Body.String(), `data-loading-default="Cargando..."`) {
		t.Fatalf("localized submit loading text is missing from the shell: %s", rec.Body.String())
	}
}

func TestPublicSecurityPageUsesTheSharedPageShell(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{
		Title: "Security", AppName: "redxt", Language: "en", Base: "",
		Data: struct {
			Contacts       []struct{ Type, Value string }
			Expires        string
			PGPURL         string
			PGPAvailable   bool
			ContactEnabled bool
		}{
			Contacts: []struct{ Type, Value string }{{Type: "Email", Value: "security@example.test"}},
			Expires:  "2030-01-01T00:00:00Z", ContactEnabled: true,
		},
	}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "publicsecurity", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	if strings.Count(body, `<h1 class="page-title">`) != 1 || !strings.Contains(body, `<header class="page-header">`) {
		t.Fatal("public security page must have one shared page header and title")
	}
	if !strings.Contains(body, `<section class="section-card" aria-labelledby="security-resources-title">`) || !strings.Contains(body, `<h2 id="security-resources-title">`) {
		t.Fatal("public security content must be inside a labelled section card")
	}
	if !strings.Contains(body, "security@example.test") || !strings.Contains(body, "/server/security/policy") {
		t.Fatal("public security page lost its contact or policy links")
	}
}

func TestPublicSecurityPolicyAndThanksPagesUseTheSharedPageShell(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tests := []struct {
		name string
		data any
	}{
		{
			name: "securitypolicy",
			data: struct{ PolicyHTML htmltemplate.HTML }{PolicyHTML: htmltemplate.HTML("<p>Disclosure process</p>")},
		},
		{
			name: "securitythanks",
			data: struct {
				Thanks []struct{ Credit, DateText, Severity string }
			}{Thanks: []struct{ Credit, DateText, Severity string }{{Credit: "Researcher", DateText: "2025-01-01", Severity: "Low"}}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			page := Page{Title: "Security", AppName: "redxt", Language: "en", Data: tc.data}
			rec := httptest.NewRecorder()
			if err := set.Render(rec, http.StatusOK, tc.name, page); err != nil {
				t.Fatalf("Render: %v", err)
			}
			body := rec.Body.String()
			if strings.Count(body, `<h1 class="page-title">`) != 1 || !strings.Contains(body, `<header class="page-header">`) {
				t.Fatal("public security page must have one shared page header and title")
			}
			if !strings.Contains(body, `<section class="section-card" aria-labelledby=`) || !strings.Contains(body, `<h2 id=`) {
				t.Fatal("public security content must be inside a labelled section card")
			}
		})
	}
}

func TestSecurityReportStatusUsesTheSharedSubpageShell(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{
		Title: "Report status", AppName: "redxt", Language: "en",
		RequestPath: "/server/security/report/track-123",
		Data: struct{ Status, Comment, DisclosureDate string }{
			Status: "triaged", Comment: "The report is under review.", DisclosureDate: "2027-01-01",
		},
	}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "securityreportstatus", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	if strings.Count(body, `<h1 class="page-title">`) != 1 || !strings.Contains(body, `<header class="page-header">`) {
		t.Fatal("report status page must have one shared page header and title")
	}
	if !strings.Contains(body, `<nav class="breadcrumb" aria-label="Breadcrumb">`) || !strings.Contains(body, `href="/server/security"`) {
		t.Fatal("report status subpage must link back to the security hub")
	}
	if !strings.Contains(body, `<section class="section-card" aria-labelledby="security-report-status-details">`) || !strings.Contains(body, "The report is under review.") || !strings.Contains(body, "2027-01-01") {
		t.Fatal("report status details must remain visible inside a labelled card")
	}
}

func TestDPOPageUsesTheSharedPageShell(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{
		Title: "Data Protection Officer", AppName: "redxt", Language: "en",
		Data: struct{ Name, Email string }{Name: "Privacy Team", Email: "privacy@example.test"},
	}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "dpo", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	if strings.Count(body, `<h1 class="page-title">`) != 1 || !strings.Contains(body, `<header class="page-header">`) {
		t.Fatal("DPO page must have one shared page header and title")
	}
	if !strings.Contains(body, `<section class="section-card" aria-labelledby="dpo-details">`) || !strings.Contains(body, `href="mailto:privacy@example.test"`) {
		t.Fatal("DPO details must remain inside a labelled card")
	}
}

// The payload types below mirror the shapes the handler package passes
// as Page.Data. They are restated here rather than imported because the
// handler imports this package, and reaching back the other way would
// close a cycle.
type loginPayload struct {
	RegistrationOpen  bool
	ExternalProviders []loginProviderLink
	ChooserProviders  []loginProviderLink
	LDAPProvider      string
	LDAPDisplayName   string
}

type loginProviderLink struct {
	Name        string
	DisplayName string
	Path        string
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

func TestPublicFooterLinksToRepositoryDocumentation(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rec := httptest.NewRecorder()
	page := Page{
		Title: "About", AppName: "redxt", Language: "en",
		Data: struct {
			Tagline     string
			Description string
			Version     string
			Features    []string
			Links       []struct{ Title, URL string }
		}{
			Tagline: "Efficient DNS service", Description: "Authoritative and recursive DNS.",
			Version: "test", Features: []string{"DNS"},
			Links: []struct{ Title, URL string }{{Title: "Repository", URL: "https://github.com/webappsgo/redxt"}},
		},
	}
	if err := set.Render(rec, http.StatusOK, "about", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `href="https://github.com/webappsgo/redxt/tree/main/docs"`) {
		t.Fatal("public footer must link to the canonical repository docs tree")
	}
	if !strings.Contains(body, `href="/server/docs/swagger">API</a>`) {
		t.Fatal("public footer must link to the API explorer with its API label")
	}
}

func TestPasswordChangePageOnlyRequestsNewPassword(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	page := Page{Title: "Choose password", AppName: "redxt", Language: "en", Base: "", CSRF: "csrf-token"}
	recorder := httptest.NewRecorder()
	if err := set.Render(recorder, http.StatusOK, "passwordchange", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := recorder.Body.String()
	for _, want := range []string{`action="/server/auth/password/change-required"`, `name="csrf_token"`, `name="new_password"`, `autocomplete="new-password"`} {
		if !strings.Contains(body, want) {
			t.Errorf("password-change page missing %q", want)
		}
	}
	if strings.Contains(body, "current_password") || strings.Contains(body, "onsubmit=") {
		t.Fatalf("forced password-change form asks for extra credentials or requires JavaScript: %s", body)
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
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store for a page that contains forms", got)
	}

	body := rec.Body.String()
	if body == "" {
		t.Fatal("rendered an empty body")
	}
	if !strings.Contains(body, `<input type="hidden" name="csrf_token" value="tok">`) {
		t.Error("body omits the canonical CSRF field")
	}
	if strings.Contains(body, "submit_id") {
		t.Error("rendered forms must not include a submit_id field")
	}
	if !strings.Contains(body, "Sign in") {
		t.Error("body omits the page title")
	}
	if !strings.Contains(body, `<meta name="application-name" content="redxt">`) {
		t.Error("body omits the configured application name required for PWA cache cleanup")
	}
	if strings.Count(body, `<main id="main-content" class="site-main"`) != 1 {
		t.Error("public page must render exactly one site-main landmark")
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "<script ") && !strings.Contains(body, "/static/js/app.js?v=") {
		t.Error("body contains inline or non-PWA JavaScript")
	}
}

func TestCSRFFieldEscapesCookieValue(t *testing.T) {
	got := string(csrfField(`a"<&`))
	want := `<input type="hidden" name="csrf_token" value="a&#34;&lt;&amp;">`
	if got != want {
		t.Fatalf("csrfField = %q, want %q", got, want)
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
		`<html lang="en" dir="ltr" class="theme-dark" data-theme="dark">`,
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

func TestThemePreferenceIsRenderedOnTheDocumentRoot(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, tc := range []struct {
		name  string
		theme string
		want  string
	}{
		{name: "light", theme: "light", want: `<html lang="en" dir="ltr" class="theme-light" data-theme="light">`},
		{name: "auto", want: `<html lang="en" dir="ltr" class="theme-auto">`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			page := Page{Title: "About", AppName: "redxt", Language: "en", Theme: tc.theme, Data: struct {
				Tagline, Description, Version string
				Features                      []string
				Links                         []struct{ URL, Title string }
			}{}}
			if err := set.Render(rec, http.StatusOK, "about", page); err != nil {
				t.Fatalf("Render: %v", err)
			}
			if !strings.Contains(rec.Body.String(), tc.want) {
				t.Fatalf("document root does not reflect %s theme: missing %q", tc.name, tc.want)
			}
		})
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

func TestAdminSchedulerUsesLocalizedResultStatuses(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	task := struct {
		Name, Description, Schedule, LastStatus, LastStatusDisplay     string
		Running, Enabled, HasLastRun, HasNextRun                       bool
		LastRunDisplay, LastRunRFC3339, NextRunDisplay, NextRunRFC3339 string
	}{Name: "database_check", Schedule: "@hourly", LastStatus: "success", LastStatusDisplay: "Erfolgreich"}
	history := []struct {
		StartedAtDisplay, StartedAtRFC3339, FinishedAtDisplay, FinishedAtRFC3339 string
		DurationDisplay, StatusDisplay, Message                                  string
		HasFinishedAt                                                            bool
	}{
		{StartedAtDisplay: "17.12.2026 10:00:00 CET", StartedAtRFC3339: "2026-12-17T09:00:00Z", DurationDisplay: "1 Sekunde", StatusDisplay: "Erfolgreich"},
		{StartedAtDisplay: "17.12.2026 11:00:00 CET", StartedAtRFC3339: "2026-12-17T10:00:00Z", DurationDisplay: "1 Sekunde", StatusDisplay: "Fehlgeschlagen"},
	}
	page := Page{Title: "Geplante Aufgaben", AppName: "redxt", Language: "de", Base: "/server/administration", AdminName: "admin", Admin: true, CSRF: "csrf", Data: struct {
		Tasks []struct {
			Name, Description, Schedule, LastStatus, LastStatusDisplay     string
			Running, Enabled, HasLastRun, HasNextRun                       bool
			LastRunDisplay, LastRunRFC3339, NextRunDisplay, NextRunRFC3339 string
		}
		HistoryTask string
		History     []struct {
			StartedAtDisplay, StartedAtRFC3339, FinishedAtDisplay, FinishedAtRFC3339 string
			DurationDisplay, StatusDisplay, Message                                  string
			HasFinishedAt                                                            bool
		}
	}{Tasks: []struct {
		Name, Description, Schedule, LastStatus, LastStatusDisplay     string
		Running, Enabled, HasLastRun, HasNextRun                       bool
		LastRunDisplay, LastRunRFC3339, NextRunDisplay, NextRunRFC3339 string
	}{task}, HistoryTask: "database_check", History: history}}
	rec := httptest.NewRecorder()
	if err := set.Render(rec, http.StatusOK, "adminscheduler", page); err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := rec.Body.String()
	for _, want := range []string{"Erfolgreich", "Fehlgeschlagen"} {
		if !strings.Contains(body, want) {
			t.Errorf("German scheduler page is missing localized result %q", want)
		}
	}
	for _, unwanted := range []string{">success<", ">failed<"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("German scheduler page contains raw result %q", unwanted)
		}
	}
}

func TestPersonalAndOrganizationDomainListsUseLocalizedCopy(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	type domainItem struct{ Domain, Status, SSLStatus string }
	type userData struct{ Domains []domainItem }
	type orgData struct {
		Slug    string
		Domains []domainItem
	}
	domains := []domainItem{{Domain: "example.test", Status: "Ausstehend", SSLStatus: "Abgelaufen"}}
	tests := []struct {
		name      string
		page      Page
		emptyData any
		want      []string
		emptyWant string
	}{
		{
			name:      "userdomains",
			page:      Page{Title: "Deine Domains", AppName: "redxt", Language: "de", Base: "", Data: userData{Domains: domains}},
			emptyData: userData{},
			want:      []string{"Deine Domains", "Domain hinzufügen", "example.test", "Status", "Ausstehend", "SSL", "Abgelaufen"},
			emptyWant: "Es wurden keine Domains hinzugefügt.",
		},
		{
			name:      "orgdomains",
			page:      Page{Title: "Domains von example", AppName: "redxt", Language: "de", Base: "", Data: orgData{Slug: "example", Domains: domains}},
			emptyData: orgData{Slug: "example"},
			want:      []string{"Domains von example", "Domain zu dieser Organisation hinzufügen", "example.test", "Status", "Ausstehend", "SSL", "Abgelaufen"},
			emptyWant: "Dieser Organisation wurden keine Domains hinzugefügt.",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			if err := set.Render(rec, http.StatusOK, test.name, test.page); err != nil {
				t.Fatalf("Render: %v", err)
			}
			body := rec.Body.String()
			for _, want := range test.want {
				if !strings.Contains(body, want) {
					t.Errorf("rendered page is missing %q", want)
				}
			}
			for _, unwanted := range []string{"Custom domains", "Add a custom domain", "No custom domains have been added.", "pending", "expired"} {
				if strings.Contains(body, unwanted) {
					t.Errorf("rendered page contains untranslated text %q", unwanted)
				}
			}
			emptyPage := test.page
			emptyPage.Data = test.emptyData
			emptyRecorder := httptest.NewRecorder()
			if err := set.Render(emptyRecorder, http.StatusOK, test.name, emptyPage); err != nil {
				t.Fatalf("Render empty page: %v", err)
			}
			if !strings.Contains(emptyRecorder.Body.String(), test.emptyWant) {
				t.Errorf("empty page is missing localized text %q", test.emptyWant)
			}
		})
	}
}

func TestPersonalAndOrganizationDomainManagementUsesLocalizedCopy(t *testing.T) {
	set, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	type domainView struct {
		Domain, VerificationStatus, VerificationStatusDisplay string
		SSLStatusDisplay, SSLChallenge, SSLChallengeDisplay   string
		Purpose                                               string
		SSLEnabled                                            bool
	}
	type verificationRecord struct{ Name, Type, Value string }
	type routing struct {
		Target, Instructions string
		TargetIPs            []string
	}
	type dnsInstructions struct {
		Verification verificationRecord
		Routing      routing
	}
	type manageData struct {
		Slug   string
		Domain domainView
		Record verificationRecord
	}
	type dnsData struct {
		Slug   string
		Domain domainView
		DNS    dnsInstructions
	}
	domain := domainView{
		Domain: "example.test", VerificationStatus: "pending", VerificationStatusDisplay: "Ausstehend",
		SSLStatusDisplay: "Aktiv", SSLChallenge: "auto", SSLChallengeDisplay: "Automatisch",
		Purpose: "gateway", SSLEnabled: true,
	}
	record := verificationRecord{Name: "_verify.example.test", Type: "TXT", Value: "verify-token"}
	dns := dnsInstructions{Verification: record, Routing: routing{
		Target: "dns.example.test", Instructions: "Erstelle einen CNAME-Eintrag mit dem Ziel dns.example.test.",
		TargetIPs: []string{"192.0.2.10"},
	}}
	tests := []struct {
		name string
		page Page
		want []string
	}{
		{name: "userdomainadd", page: Page{Title: "Benutzerdefinierte Domain hinzufügen", Language: "de", Data: nil}, want: []string{"Domainname", "Domain hinzufügen", "Zurück zu den Domains"}},
		{name: "orgdomainadd", page: Page{Title: "Organisationsdomain hinzufügen", Language: "de", Data: struct{ Slug string }{Slug: "example"}}, want: []string{"Domainname", "Domain hinzufügen", "Zurück zu den Domains"}},
		{name: "userdomain", page: Page{Title: domain.Domain, Language: "de", Data: manageData{Domain: domain, Record: record}}, want: []string{"Verifizierung: Ausstehend", "SSL konfigurieren", "Domain löschen", "Domaininhaberschaft nachweisen"}},
		{name: "orgdomain", page: Page{Title: domain.Domain, Language: "de", CSRF: "csrf", Data: manageData{Slug: "example", Domain: domain, Record: record}}, want: []string{"Verwendungszweck", "Datengateway", "DNS-Anleitung", "Verwendungszweck speichern"}},
		{name: "userdomaindns", page: Page{Title: "DNS-Konfiguration für example.test", Language: "de", Data: dnsData{Domain: domain, DNS: dns}}, want: []string{"Veröffentlich", "DNS-Einträge prüfen", "Weiterleitung", "CNAME-Ziel"}},
		{name: "orgdomaindns", page: Page{Title: "DNS-Konfiguration für example.test", Language: "de", Data: dnsData{Slug: "example", Domain: domain, DNS: dns}}, want: []string{"Veröffentlich", "DNS-Einträge prüfen", "Weiterleitung", "CNAME-Ziel"}},
		{name: "userdomainssl", page: Page{Title: "SSL für example.test", Language: "de", Data: manageData{Domain: domain}}, want: []string{"Status: Aktiv", "Challenge: Automatisch", "DNS-Anbieter", "DNS-Zugangsdaten als JSON", "Zertifikat jetzt erneuern"}},
		{name: "orgdomainssl", page: Page{Title: "SSL für example.test", Language: "de", Data: manageData{Slug: "example", Domain: domain}}, want: []string{"Status: Aktiv", "Challenge: Automatisch", "DNS-Anbieter", "DNS-Zugangsdaten als JSON", "Zertifikat jetzt erneuern"}},
		{name: "userdomaindelete", page: Page{Title: "example.test löschen", Language: "de", Data: struct{ Domain string }{Domain: domain.Domain}}, want: []string{"Domainnamen bestätigen", "Domain löschen", "Abbrechen"}},
		{name: "orgdomaindelete", page: Page{Title: "example.test löschen", Language: "de", Data: struct{ Slug, Domain string }{Slug: "example", Domain: domain.Domain}}, want: []string{"Domainnamen bestätigen", "Domain löschen", "Abbrechen"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			if err := set.Render(rec, http.StatusOK, test.name, test.page); err != nil {
				t.Fatalf("Render: %v", err)
			}
			body := rec.Body.String()
			for _, want := range test.want {
				if !strings.Contains(body, want) {
					t.Errorf("German domain page is missing %q", want)
				}
			}
			for _, unwanted := range []string{"Add domain", "Back to custom domains", "Verify domain", "Check DNS records", "Save purpose", "DNS provider", "Delete domain"} {
				if strings.Contains(body, unwanted) {
					t.Errorf("German domain page contains untranslated copy %q", unwanted)
				}
			}
		})
	}
}
