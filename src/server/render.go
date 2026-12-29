package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
)

// TextWidth is the column width the HTML-to-text converter renders at.
// AI.md PART 14 renders text responses for terminal clients, and 80
// columns is the width every terminal is guaranteed to have.
const TextWidth = 80

// Payload holds the three representations of one response. A handler
// fills in whichever it can and the renderer picks the one the client
// negotiated; an empty Text is derived from HTML by the PART 14
// HTML2TextConverter rather than being left blank.
type Payload struct {
	// JSON is the value serialized for a JSON response.
	JSON any
	// Text is the plain-text body, ending in a single newline.
	Text string
	// HTML is the response body fragment, wrapped into a full document
	// by the renderer.
	HTML string
	// Title names the HTML document. An empty value falls back to the
	// application name.
	Title string
	// Status is the HTTP status code. Zero means 200.
	Status int
	// OfflinePublic marks HTML that is identical for every visitor and contains no private data.
	OfflinePublic bool
	// OfflineVariant partitions a public page by the rendering preferences used for it.
	OfflineVariant string
}

// Negotiator selects the response format for a request. The two
// implementations are httputil.NegotiateAPI for /api routes and
// httputil.NegotiateFrontend for everything else.
type Negotiator func(*http.Request) httputil.Format

// WriteNegotiated writes a payload in the format the client asked for.
//
// Our own CLI is answered with JSON before the frontend chain runs, per
// the PART 14 handler example: without that check the CLI's request
// would fall through to the frontend chain's HTML default.
func WriteNegotiated(w http.ResponseWriter, r *http.Request, o Options, negotiate Negotiator, p Payload) {
	format := httputil.FormatJSON
	if !httputil.IsOurCLIClient(r) {
		format = negotiate(r)
	}

	status := p.Status
	if status == 0 {
		status = http.StatusOK
	}
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}

	switch format {
	case httputil.FormatText:
		text := p.Text
		if text == "" && p.HTML != "" {
			text = httputil.HTML2TextConverter(p.HTML, TextWidth)
		}
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		w.Header().Set("Content-Type", httputil.FormatText.ContentType())
		w.WriteHeader(status)
		_, _ = w.Write([]byte(text))

	case httputil.FormatHTML:
		lang := i18n.DefaultLanguage
		if o.Config.Server.I18n.Enabled {
			lang = i18n.LangFromRequestCookie(r, o.Config.Server.I18n.CookieName)
		}
		w.Header().Set("Content-Type", httputil.FormatHTML.ContentType())
		if p.OfflinePublic && p.OfflineVariant != "" {
			w.Header().Set("X-Offline-Cache", "public")
			w.Header().Set("X-Offline-Variant", p.OfflineVariant)
			w.Header().Add("Vary", "Cookie")
			w.Header().Add("Vary", "Accept-Language")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(HTMLDocument(o, p, lang)))

	default:
		w.Header().Set("Content-Type", httputil.FormatJSON.ContentType())
		w.WriteHeader(status)
		_ = apierror.WriteJSON(w, p.JSON)
	}
}

// WriteError renders an error in the format the client asked for. The
// error's internal cause never reaches the response, per the PART 11
// public endpoint safety principle.
func WriteError(w http.ResponseWriter, r *http.Request, o Options, e *apierror.Error) {
	negotiate := httputil.NegotiateFrontend
	if isAPIPath(r.URL.Path, o.Config.APIBasePath()) {
		negotiate = httputil.NegotiateAPI
	}

	envelope := apierror.Response{
		OK:      false,
		Error:   e.Code,
		Message: e.Message,
		Details: e.Details,
	}

	WriteNegotiated(w, r, o, negotiate, Payload{
		JSON:   envelope,
		Text:   e.Code + ": " + e.Message + "\n",
		HTML:   "<h1>" + escapeHTML(e.Message) + "</h1>\n<p>" + escapeHTML(e.Code) + "</p>\n",
		Title:  e.Message,
		Status: e.HTTPStatusCode,
	})
}

// isAPIPath reports whether a path belongs to the API surface, which is
// either the versioned tree or one of its unversioned aliases.
func isAPIPath(path, apiBase string) bool {
	return path == "/api" || strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, apiBase+"/")
}

// HTMLDocument wraps a body fragment in a complete, mobile-first
// document. Every page the server renders goes through here so the
// viewport, language, and theme are never forgotten on one route. lang
// is an i18n.Supported() code; an unsupported or empty value falls
// back to i18n.DefaultLanguage rather than erroring.
func HTMLDocument(o Options, p Payload, lang string) string {
	title := p.Title
	if title == "" {
		title = o.Config.Server.ApplicationName
	}
	if !i18n.IsSupported(lang) {
		lang = i18n.DefaultLanguage
	}

	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n")
	b.WriteString(`<html lang="` + escapeHTML(lang) + `" dir="` + i18n.Direction(lang) + `">` + "\n")
	b.WriteString("<head>\n")
	b.WriteString(`  <meta charset="utf-8">` + "\n")
	b.WriteString(`  <meta name="viewport" content="width=device-width, initial-scale=1">` + "\n")
	b.WriteString("  <title>" + escapeHTML(title) + "</title>\n")
	stamp := version.AssetStamp()
	b.WriteString(`  <meta name="theme-color" content="#282a36">` + "\n")
	b.WriteString(`  <meta name="apple-mobile-web-app-capable" content="yes">` + "\n")
	b.WriteString(`  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">` + "\n")
	b.WriteString(`  <meta name="apple-mobile-web-app-title" content="` + escapeHTML(o.Config.Server.ApplicationName) + `">` + "\n")
	b.WriteString(`  <meta name="build-stamp" content="` + escapeHTML(stamp) + `">` + "\n")
	if p.OfflinePublic && p.OfflineVariant != "" {
		b.WriteString(`  <meta name="offline-variant" content="` + escapeHTML(p.OfflineVariant) + `">` + "\n")
	}
	for _, item := range []struct{ key, name string }{
		{"offline.title", "offline-title"}, {"offline.heading", "offline-heading"},
		{"offline.message", "offline-message"}, {"offline.indicator", "offline-indicator"},
		{"offline.reconnecting", "reconnecting"},
		{"install.button", "install"}, {"install.ios", "install-ios"}, {"update.reload", "reload"},
	} {
		value := i18n.Translate(lang, "pwa."+item.key)
		b.WriteString(`  <meta name="pwa-` + item.name + `" content="` + escapeHTML(value) + `">` + "\n")
	}
	b.WriteString(`  <link rel="manifest" href="/manifest.json">` + "\n")
	b.WriteString(`  <link rel="apple-touch-icon" href="/static/icons/icon-180.png?v=` + stamp + `">` + "\n")
	b.WriteString(`  <link rel="stylesheet" href="/static/css/common.css?v=` + stamp + `">` + "\n")
	b.WriteString(`  <link rel="stylesheet" href="/static/css/runtime.css?v=` + stamp + `-` + o.Config.ToastRuntimeStamp() + `">` + "\n")
	b.WriteString(`  <link rel="stylesheet" href="/static/css/components.css?v=` + stamp + `">` + "\n")
	b.WriteString(`  <link rel="stylesheet" href="/static/css/public.css?v=` + stamp + `">` + "\n")
	b.WriteString(`  <script src="/static/js/app.js?v=` + stamp + `" defer></script>` + "\n")
	b.WriteString("</head>\n")
	b.WriteString("<body>\n")
	b.WriteString(`<a class="skip-link" href="#main-content">` + escapeHTML(i18n.Translate(lang, "a11y.skip_to_content")) + "</a>\n")
	b.WriteString(`<div class="banner-dock" id="banner-dock" aria-live="polite" data-update-available="` + escapeHTML(i18n.Translate(lang, "update.available")) + `" data-update-now="` + escapeHTML(i18n.Translate(lang, "update.now")) + `" data-update-later="` + escapeHTML(i18n.Translate(lang, "update.later")) + `"></div>` + "\n")
	b.WriteString(`<main id="main-content" class="site-main">` + "\n")
	b.WriteString(`<div id="toast-container" class="toast-container" role="status" aria-label="Notifications" data-position="` + escapeHTML(o.Config.Server.Notifications.WebUI.Position) + `" data-toast-duration="` + strconv.FormatFloat(o.Config.Server.Notifications.WebUI.Duration.Duration().Seconds(), 'f', -1, 64) + `" data-toast-warning-duration="` + strconv.FormatFloat(o.Config.Server.Notifications.WebUI.WarningDuration.Duration().Seconds(), 'f', -1, 64) + `"></div>` + "\n")
	b.WriteString(p.HTML)
	if !strings.HasSuffix(p.HTML, "\n") {
		b.WriteString("\n")
	}
	b.WriteString("</main>\n")
	b.WriteString("</body>\n")
	b.WriteString("</html>\n")
	return b.String()
}

// escapeHTML escapes the five characters that can break out of HTML
// text or an attribute value.
var htmlEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"'", "&#39;",
)

// escapeHTML renders a string safe for both element text and quoted
// attribute values.
func escapeHTML(s string) string {
	return htmlEscaper.Replace(s)
}
