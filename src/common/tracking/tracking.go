// Package tracking generates consent-gated analytics tags from validated
// server tracking configuration.
package tracking

import (
	"encoding/json"
	"html"
	htmltemplate "html/template"
	"net/url"
	"strings"

	"github.com/webappsgo/redxt/src/config"
)

// Snippet contains safe external tags, same-origin script content, and the
// provider origins required by the Content Security Policy.
type Snippet struct {
	Name         string
	Tags         htmltemplate.HTML
	Body         string
	ScriptHosts  []string
	ConnectHosts []string
}

// Build maps one configured provider to external tags and optional same-origin
// JavaScript. The body is never embedded in an HTML page.
func Build(cfg config.Tracking) (Snippet, bool) {
	id := html.EscapeString(cfg.ID)
	base := strings.TrimSuffix(cfg.URL, "/")
	if cfg.Type == "" || cfg.Type == "none" {
		return Snippet{}, false
	}
	result := Snippet{Name: typeName(cfg.Type)}
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			result.Tags = htmltemplate.HTML(`<script async src="https://www.googletagmanager.com/gtag/js?id=` + url.QueryEscape(cfg.ID) + `"></script><script async src="/server/tracking.js"></script>`)
			result.Body = "window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}" +
				"gtag('js',new Date());gtag('config'," + jsString(cfg.ID) + ");"
		} else {
			result.Tags = htmltemplate.HTML(`<script async src="https://www.google-analytics.com/analytics.js"></script><script async src="/server/tracking.js"></script>`)
			result.Body = "window.ga=window.ga||function(){(ga.q=ga.q||[]).push(arguments)};ga.l=+new Date;" +
				"ga('create'," + jsString(cfg.ID) + ",'auto');ga('send','pageview');"
		}
		result.ScriptHosts = []string{"https://www.googletagmanager.com", "https://www.google-analytics.com"}
		result.ConnectHosts = []string{"https://www.google-analytics.com", "https://analytics.google.com"}
	case "matomo", "piwik":
		result.Tags = htmltemplate.HTML(`<script async src="/server/tracking.js"></script>`)
		result.Body = "var _paq=window._paq=window._paq||[];_paq.push(['trackPageView']);" +
			"_paq.push(['enableLinkTracking']);_paq.push(['setTrackerUrl'," + jsString(base+"/matomo.php") + "]);" +
			"_paq.push(['setSiteId'," + jsString(cfg.ID) + "]);var g=document.createElement('script');" +
			"g.async=true;g.src=" + jsString(base+"/matomo.js") + ";document.head.appendChild(g);"
		result.addOrigin(base)
	case "owa":
		result.Tags = htmltemplate.HTML(`<script async src="/server/tracking.js"></script>`)
		result.Body = "var owa_baseUrl=" + jsString(base+"/") + ";var owa_cmds=window.owa_cmds=window.owa_cmds||[];" +
			"owa_cmds.push(['setSiteId'," + jsString(cfg.ID) + "]);owa_cmds.push(['trackPageView']);owa_cmds.push(['trackClicks']);" +
			"var o=document.createElement('script');o.async=true;" +
			"o.src=owa_baseUrl+'modules/base/js/owa.tracker-combined-min.js';document.head.appendChild(o);"
		result.addOrigin(base)
	case "fathom":
		src := "https://cdn.usefathom.com/script.js"
		if cfg.URL != "" {
			src = base + "/tracker.js"
			result.addOrigin(base)
		} else {
			result.ScriptHosts = append(result.ScriptHosts, "https://cdn.usefathom.com")
			result.ConnectHosts = append(result.ConnectHosts, "https://cdn.usefathom.com")
		}
		result.Tags = htmltemplate.HTML(`<script defer src="` + html.EscapeString(src) + `" data-site="` + id + `"></script>`)
	case "plausible":
		src := "https://plausible.io/js/script.js"
		if cfg.URL != "" {
			src = base + "/js/script.js"
			result.addOrigin(base)
		} else {
			result.ScriptHosts = append(result.ScriptHosts, "https://plausible.io")
			result.ConnectHosts = append(result.ConnectHosts, "https://plausible.io")
		}
		result.Tags = htmltemplate.HTML(`<script defer data-domain="` + id + `" src="` + html.EscapeString(src) + `"></script>`)
	case "umami":
		result.Tags = htmltemplate.HTML(`<script defer src="` + html.EscapeString(base) + `/script.js" data-website-id="` + id + `"></script>`)
		result.addOrigin(base)
	case "simple":
		result.Tags = htmltemplate.HTML(`<script async defer src="https://scripts.simpleanalyticscdn.com/latest.js"></script>`)
		result.ScriptHosts = append(result.ScriptHosts, "https://scripts.simpleanalyticscdn.com")
		result.ConnectHosts = append(result.ConnectHosts, "https://queue.simpleanalyticscdn.com")
	case "cloudflare":
		result.Tags = htmltemplate.HTML(`<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token": "` + id + `"}'></script>`)
		result.ScriptHosts = append(result.ScriptHosts, "https://static.cloudflareinsights.com")
		result.ConnectHosts = append(result.ConnectHosts, "https://cloudflareinsights.com")
	default:
		return Snippet{}, false
	}
	return result, true
}

// TypeName returns the operator-facing name for one supported provider.
func TypeName(value string) string { return typeName(value) }

func typeName(value string) string {
	switch value {
	case "google":
		return "Google Analytics"
	case "matomo":
		return "Matomo"
	case "piwik":
		return "Piwik"
	case "owa":
		return "Open Web Analytics"
	case "fathom":
		return "Fathom Analytics"
	case "plausible":
		return "Plausible Analytics"
	case "umami":
		return "Umami"
	case "simple":
		return "Simple Analytics"
	case "cloudflare":
		return "Cloudflare Web Analytics"
	default:
		return ""
	}
}

func jsString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func (s *Snippet) addOrigin(value string) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return
	}
	origin := parsed.Scheme + "://" + parsed.Host
	s.ScriptHosts = append(s.ScriptHosts, origin)
	s.ConnectHosts = append(s.ConnectHosts, origin)
}

// Noscript returns the Simple Analytics pixel, which belongs directly after
// the opening body tag and is emitted only after analytics consent.
func Noscript(cfg config.Tracking) htmltemplate.HTML {
	if cfg.Type != "simple" {
		return ""
	}
	return htmltemplate.HTML(`<noscript><img src="https://queue.simpleanalyticscdn.com/noscript.gif" alt="" referrerpolicy="no-referrer-when-downgrade" /></noscript>`)
}
